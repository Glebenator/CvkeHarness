package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

// auditRecorder is an Authority that only records Audit calls.
type auditRecorder struct {
	authority.Authority
	mu     sync.Mutex
	events []authority.AuditEvent
}

func (a *auditRecorder) Audit(_ context.Context, e authority.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

func recoveryFixture(t *testing.T) (*recovery.Engine, string) {
	t.Helper()
	if !recovery.Supported() {
		t.Skip("recovery executor is unsupported on this platform")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := state.Open(filepath.Join(base, "state", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	e, err := recovery.New(context.Background(), s, recovery.Options{Roots: []string{target}, Policy: "policy-hash"})
	if err != nil {
		t.Fatal(err)
	}
	return e, target
}

func policyWith(t *testing.T, overrides map[string]string) sp.EffectivePolicy {
	t.Helper()
	selection := sp.DefaultSelection()
	for id, v := range overrides {
		if err := selection.SetOverride(id, v); err != nil {
			t.Fatal(err)
		}
	}
	policy, err := sp.Resolve(selection)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRecoveryManageReviewRunAndAudit(t *testing.T) {
	e, target := recoveryFixture(t)
	audit := &auditRecorder{}
	tools, err := NewRecoveryTools(RecoveryToolsConfig{Engine: e, Authority: audit})
	if err != nil {
		t.Fatal(err)
	}
	tool := tools[0].(*RecoveryManageTool)
	ctx := context.Background()
	path := filepath.Join(target, "config")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	prep := mustJSON(t, RecoveryArguments{Action: "prepare", Changes: []recovery.Change{{Action: "replace", Path: path, Content: "new"}}})
	res, err := tool.Run(ctx, prep)
	if err != nil {
		t.Fatal(err)
	}
	var prepared struct{ ID, Digest, Status string }
	if err := json.Unmarshal([]byte(res.Output), &prepared); err != nil || prepared.Status != recovery.Ready {
		t.Fatalf("prepare output %s: %v", res.Output, err)
	}

	apply := mustJSON(t, RecoveryArguments{Action: "apply", ID: prepared.ID, Digest: prepared.Digest})
	effects, err := tool.Effects(apply)
	if err != nil {
		t.Fatal(err)
	}
	if v := policyWith(t, map[string]string{sp.SettingFileOverwrite: "deny"}).Evaluate(effects); v.Decision != sp.DecisionDeny {
		t.Fatalf("denied overwrite not enforced: %+v", v)
	}
	if v := policyWith(t, nil).Evaluate(effects); v.Decision == sp.DecisionAllow {
		t.Fatalf("recovery apply auto-allowed under the default policy: %+v", v)
	}
	if _, err := tool.Review(ctx, mustJSON(t, RecoveryArguments{Action: "apply", ID: prepared.ID, Digest: strings.Repeat("0", 64)})); err == nil {
		t.Fatal("card built for a different digest")
	}
	if _, err := tool.Review(ctx, mustJSON(t, RecoveryArguments{Action: "apply_service", ID: prepared.ID, Digest: prepared.Digest})); err == nil {
		t.Fatal("file plan reviewed as a service plan")
	}
	card, err := tool.Review(ctx, apply)
	if err != nil {
		t.Fatal(err)
	}
	if card.Reversibility != approval.Recoverable || len(card.Changes) != 1 || card.Changes[0].Subject != path || card.Changes[0].Action != "modify" || approval.EffectiveTier(card) != approval.Tier1 {
		t.Fatalf("card: %+v", card)
	}

	res, err = tool.Run(ctx, apply)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Output, `"status":"committed"`) {
		t.Fatalf("apply output %s", res.Output)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Fatalf("target content %q", got)
	}
	recover := mustJSON(t, RecoveryArguments{Action: "recover", ID: prepared.ID, Digest: prepared.Digest})
	if card, err = tool.Review(ctx, recover); err != nil || card.Changes[0].Action != "restore" {
		t.Fatalf("recover card %+v %v", card, err)
	}
	if res, err = tool.Run(ctx, recover); err != nil || !strings.Contains(res.Output, `"status":"recovered"`) {
		t.Fatalf("recover %s %v", res.Output, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Fatalf("restored content %q", got)
	}
	if len(audit.events) != 2 || audit.events[0].Kind != authority.AuditRecoveryOutcome || audit.events[0].Decision != recovery.Committed || audit.events[1].Decision != recovery.Recovered || audit.events[0].Target != prepared.ID {
		t.Fatalf("audit events: %+v", audit.events)
	}
}

func TestRecoveryEffectsFailClosedAndCoverServicePolicy(t *testing.T) {
	tool := &RecoveryManageTool{}
	for _, raw := range []string{``, `{}`, `{"action":"rm"}`, `{"action":"apply"}`, `{"action":"apply","id":"x","unknown":1}`, `{"action":"list"} {"action":"apply"}`} {
		if effects, err := tool.Effects(json.RawMessage(raw)); err == nil {
			t.Fatalf("effects for %q: %+v", raw, effects)
		}
	}
	policy := policyWith(t, map[string]string{sp.SettingServiceChanges: "deny"})
	for _, action := range []string{"apply_service", "recover_service", "apply_ssh", "recover_ssh", "confirm_ssh"} {
		effects, err := tool.Effects(mustJSON(t, RecoveryArguments{Action: action, ID: "id", Digest: "digest"}))
		if err != nil {
			t.Fatal(err)
		}
		if v := policy.Evaluate(effects); v.Decision != sp.DecisionDeny {
			t.Fatalf("%s bypassed denied service policy", action)
		}
	}
	policy = policyWith(t, map[string]string{sp.SettingFileOverwrite: "deny"})
	for _, action := range []string{"apply_snapshot", "recover_snapshot"} {
		effects, _ := tool.Effects(mustJSON(t, RecoveryArguments{Action: action, ID: "id", Digest: "digest"}))
		if v := policy.Evaluate(effects); v.Decision != sp.DecisionDeny {
			t.Fatalf("snapshot bypassed denied overwrite: %s", action)
		}
	}
}

func TestSSHActionsCannotMixAdaptersOrRewriteAPlan(t *testing.T) {
	for _, raw := range []string{
		`{"action":"prepare","service":"nginx","ssh_service":"ssh"}`,
		`{"action":"apply_ssh","id":"id","ssh_service":"different"}`,
		`{"action":"confirm_ssh","id":"id","changes":[{"action":"delete","path":"/etc/passwd"}]}`,
		`{"action":"ssh_services","ssh_service":"ssh"}`,
	} {
		if _, err := decodeRecovery(json.RawMessage(raw)); err == nil {
			t.Fatalf("mixed SSH action accepted: %s", raw)
		}
	}
}

func TestSnapshotActionsAreExplicitAndConservativelyScoped(t *testing.T) {
	for _, raw := range []string{`{"action":"snapshot_prepare","snapshot":"work","changes":[{"action":"delete","path":"/etc/passwd"}]}`, `{"action":"apply_snapshot","id":"id","snapshot":"other"}`, `{"action":"snapshot_restore_prepare","id":"id","service":"nginx"}`} {
		if _, err := decodeRecovery(json.RawMessage(raw)); err == nil {
			t.Fatalf("mixed action accepted: %s", raw)
		}
	}
}

func TestRecoveryDeleteCardIsTier2(t *testing.T) {
	e, target := recoveryFixture(t)
	path := filepath.Join(target, "obsolete")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	op, err := e.Prepare(context.Background(), recovery.Request{Changes: []recovery.Change{{Action: "delete", Path: path}}})
	if err != nil {
		t.Fatal(err)
	}
	card := RecoveryCard("apply", op)
	if approval.EffectiveTier(card) != approval.Tier2 {
		t.Fatalf("destructive recovery delete is not Tier 2: %+v", card)
	}
}
