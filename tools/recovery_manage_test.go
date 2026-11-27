package tools

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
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

// localTools builds the recovery tools for a session whose target is this
// machine.
func localTools(t *testing.T, e *recovery.Engine, audit authority.Authority) (*RecoveryManageTool, *RecoveryFleetTool) {
	t.Helper()
	list, err := NewRecoveryTools(RecoveryToolsConfig{Engine: e, Authority: audit, Session: RecoverySession{Host: "lab-host", Local: true}})
	if err != nil {
		t.Fatal(err)
	}
	return list[0].(*RecoveryManageTool), list[1].(*RecoveryFleetTool)
}

func prepareOp(t *testing.T, e *recovery.Engine, changes ...recovery.Change) recovery.Operation {
	t.Helper()
	op, err := e.Prepare(context.Background(), recovery.Request{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func TestRecoveryManageReviewRunAndAudit(t *testing.T) {
	e, target := recoveryFixture(t)
	audit := &auditRecorder{}
	tool, _ := localTools(t, e, audit)
	ctx := context.Background()
	path := filepath.Join(target, "config")
	writeFile(t, path, "old")
	prep := mustJSON(t, RecoveryArguments{Action: "prepare", Changes: []recovery.Change{{Action: "replace", Path: path, Content: "new"}}})
	res, err := tool.Run(ctx, prep)
	if err != nil || res.Failed {
		t.Fatal(err, res)
	}
	var prepared struct{ ID, Digest, Status, Label string }
	if err := json.Unmarshal([]byte(res.Output), &prepared); err != nil || prepared.Status != recovery.Ready || prepared.Label != OperationLabel(prepared.Digest) {
		t.Fatalf("prepare output %s: %v", res.Output, err)
	}

	apply := mustJSON(t, RecoveryArguments{Action: "apply", ID: prepared.ID, Digest: prepared.Digest})
	effects, err := tool.Effects(apply)
	if err != nil {
		t.Fatal(err)
	}
	if len(effects) == 0 || effects[0].Setting != sp.SettingFileOverwrite || effects[0].Target != path {
		t.Fatalf("replace effects: %+v", effects)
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
	if _, err := tool.Effects(mustJSON(t, RecoveryArguments{Action: "apply", ID: prepared.ID, Digest: strings.Repeat("0", 64)})); err == nil {
		t.Fatal("effects for a different digest")
	}
	if _, err := tool.Review(ctx, mustJSON(t, RecoveryArguments{Action: "apply_service", ID: prepared.ID, Digest: prepared.Digest})); err == nil {
		t.Fatal("file plan reviewed as a service plan")
	}
	card, err := tool.Review(ctx, apply)
	if err != nil {
		t.Fatal(err)
	}
	label := OperationLabel(prepared.Digest)
	if card.Reversibility != approval.Recoverable || card.Target.Host != "lab-host" || len(card.Changes) != 1 || approval.SalientTarget(card) != label ||
		card.Changes[0].Subject != path || card.Changes[0].Action != "modify" || approval.EffectiveTier(card) != approval.Tier1 {
		t.Fatalf("card: %+v", card)
	}

	res, err = tool.Run(ctx, apply)
	if err != nil || res.Failed {
		t.Fatal(err, res)
	}
	if !strings.Contains(res.Output, `"status":"committed"`) {
		t.Fatalf("apply output %s", res.Output)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Fatalf("target content %q", got)
	}
	recover := mustJSON(t, RecoveryArguments{Action: "recover", ID: prepared.ID, Digest: prepared.Digest})
	if card, err = tool.Review(ctx, recover); err != nil || card.Changes[0].Action != "modify" || !strings.Contains(card.Changes[0].Before, sha256Hex("new")) {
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

// Effects come from the verified manifest: a pure create is a create (Tier
// 1), and undoing it is a delete (Tier 2), which the short operation label
// lets an operator confirm even when every path is longer than the 64-byte
// re-type limit.
func TestRecoveryEffectsFollowManifestAndTier2IsConfirmable(t *testing.T) {
	e, target := recoveryFixture(t)
	tool, _ := localTools(t, e, nil)
	ctx := context.Background()
	deep := filepath.Join(target, strings.Repeat("d", 40), strings.Repeat("e", 40))
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	created := filepath.Join(deep, "created-file-with-a-long-name.conf")
	op := prepareOp(t, e, recovery.Change{Action: "create", Path: created, Content: "x"})
	apply := mustJSON(t, RecoveryArguments{Action: "apply", ID: op.ID, Digest: op.Digest})
	effects, err := tool.Effects(apply)
	if err != nil || len(effects) == 0 || effects[0].Setting != sp.SettingFileCreate {
		t.Fatalf("create effects: %+v %v", effects, err)
	}
	card, err := tool.Review(ctx, apply)
	if err != nil {
		t.Fatal(err)
	}
	card.Effects = effects
	if tier := approval.EffectiveTier(card); tier != approval.Tier1 {
		t.Fatalf("pure create card is %s", tier)
	}
	if _, err := tool.Run(ctx, apply); err != nil {
		t.Fatal(err)
	}
	recover := mustJSON(t, RecoveryArguments{Action: "recover", ID: op.ID, Digest: op.Digest})
	effects, err = tool.Effects(recover)
	if err != nil || len(effects) == 0 || effects[0].Setting != sp.SettingFileDelete || effects[0].Target != created {
		t.Fatalf("undoing a create: %+v %v", effects, err)
	}
	card, err = tool.Review(ctx, recover)
	if err != nil {
		t.Fatal(err)
	}
	card.Effects = effects
	if len(created) <= 64 || approval.EffectiveTier(card) != approval.Tier2 {
		t.Fatalf("expected a Tier 2 card for a long path: %d %+v", len(created), card)
	}
	if got := approval.SalientTarget(card); got != OperationLabel(op.Digest) {
		t.Fatalf("Tier 2 confirmation target %q, want %q", got, OperationLabel(op.Digest))
	}
	// A deleted file comes back as a create.
	gone := filepath.Join(target, "obsolete")
	writeFile(t, gone, "keep")
	del := prepareOp(t, e, recovery.Change{Action: "delete", Path: gone})
	effects = RecoveryOperationEffects("apply", del)
	restored := RecoveryOperationEffects("recover", del)
	if effects[0].Setting != sp.SettingFileDelete || restored[0].Setting != sp.SettingFileCreate {
		t.Fatalf("delete/restore effects: %+v %+v", effects, restored)
	}
}

func TestRecoveryEffectsFailClosedAndCoverServicePolicy(t *testing.T) {
	tool := &RecoveryManageTool{}
	id, digest := strings.Repeat("a", 32), strings.Repeat("b", 64)
	for _, raw := range []string{``, `{}`, `[]`, `{"action":"rm"}`, `{"action":"apply"}`, `{"action":"apply","id":"x","unknown":1}`, `{"action":"list"} {"action":"apply"}`,
		`{"action":"apply","id":"` + id + `","digest":"` + digest + `"}`} {
		if effects, err := tool.Effects(json.RawMessage(raw)); err == nil {
			t.Fatalf("effects for %q: %+v", raw, effects)
		}
	}
	service := recovery.Operation{Plan: recovery.Manifest{Service: &recovery.ServicePlan{}, Entries: []recovery.Entry{{Action: "replace", Path: "/srv/nginx/nginx.conf"}}}}
	ssh := recovery.Operation{Plan: recovery.Manifest{SSH: &recovery.SSHPlan{}, Entries: []recovery.Entry{{Action: "replace", Path: "/srv/ssh/sshd_config"}}}}
	policy := policyWith(t, map[string]string{sp.SettingServiceChanges: "deny"})
	for action, op := range map[string]recovery.Operation{"apply_service": service, "recover_service": service, "apply_ssh": ssh, "recover_ssh": ssh, "confirm_ssh": ssh} {
		if v := policy.Evaluate(RecoveryOperationEffects(action, op)); v.Decision != sp.DecisionDeny {
			t.Fatalf("%s bypassed denied service policy", action)
		}
	}
	restore := recovery.Operation{Plan: recovery.Manifest{Snapshot: &recovery.SnapshotPlan{Action: "restore"}}}
	checkpoint := recovery.Operation{Plan: recovery.Manifest{Snapshot: &recovery.SnapshotPlan{Action: "checkpoint"}}}
	if v := policyWith(t, map[string]string{sp.SettingFileOverwrite: "deny"}).Evaluate(RecoveryOperationEffects("apply_snapshot", restore)); v.Decision != sp.DecisionDeny {
		t.Fatal("snapshot restore bypassed denied overwrite")
	}
	if v := policyWith(t, map[string]string{sp.SettingFileCreate: "deny"}).Evaluate(RecoveryOperationEffects("recover_snapshot", checkpoint)); v.Decision != sp.DecisionDeny {
		t.Fatal("checkpoint bypassed denied create")
	}
}

// Arguments decode strictly: a duplicate key would let two readers of the
// same text see different values, and an action on an operation names it
// exactly.
func TestRecoveryArgumentsDecodeStrictly(t *testing.T) {
	id, digest := strings.Repeat("a", 32), strings.Repeat("b", 64)
	for _, raw := range []string{
		`{"action":"list","action":"prepare"}`,
		`{"action":"prepare","changes":[{"action":"create","path":"/srv/a","path":"/etc/passwd"}]}`,
		`{"action":"prepare","changes":[{"action":"create","path":"/srv/a","owner":"root"}]}`,
		`{"action":"apply","id":"` + id + `"}`,
		`{"action":"apply","id":"` + strings.ToUpper(id) + `","digest":"` + digest + `"}`,
		`{"action":"recover","id":"` + id + `","digest":"` + digest[:63] + `"}`,
		`{"action":"reconcile","id":"` + id + `"}`,
		`{"action":"inspect","id":"` + id + `","digest":"` + digest + `"}`,
		`{"action":"apply","id":"` + id + `","digest":"` + digest + `"} trailing`,
	} {
		if _, err := decodeRecovery(json.RawMessage(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, raw := range []string{
		`{"action":"apply","id":"` + id + `","digest":"` + digest + `"}`,
		`{"action":"prepare","changes":[{"action":"create","path":"/srv/a"},{"action":"create","path":"/srv/b"}]}`,
		`{"action":"inspect","id":"` + id + `"}`,
	} {
		if _, err := decodeRecovery(json.RawMessage(raw)); err != nil {
			t.Fatalf("refused %s: %v", raw, err)
		}
	}
}

// Deterministic refusals happen in Precheck, before any card: a mutation
// while the session targets another host, and a preparation outside the
// operator's scope. Read-only actions stay available.
func TestRecoveryPrecheckRefusals(t *testing.T) {
	e, target := recoveryFixture(t)
	list, err := NewRecoveryTools(RecoveryToolsConfig{Engine: e, Session: RecoverySession{Host: "db-7.example", Local: false}})
	if err != nil {
		t.Fatal(err)
	}
	remote := list[0].(*RecoveryManageTool)
	id, digest := strings.Repeat("a", 32), strings.Repeat("b", 64)
	for _, raw := range []string{
		`{"action":"prepare","changes":[{"action":"create","path":"` + filepath.Join(target, "x") + `"}]}`,
		`{"action":"apply","id":"` + id + `","digest":"` + digest + `"}`,
		`{"action":"recover","id":"` + id + `","digest":"` + digest + `"}`,
		`{"action":"reconcile","id":"` + id + `","digest":"` + digest + `"}`,
		`{"action":"snapshot_prepare","snapshot":"work"}`,
		`{"action":"confirm_ssh","id":"` + id + `","digest":"` + digest + `"}`,
	} {
		err := remote.Precheck(json.RawMessage(raw))
		var refusal *RefusalError
		if !errors.Is(err, ErrNotApprovable) || !errors.As(err, &refusal) || !errors.Is(err, errRemoteTarget) || !strings.Contains(err.Error(), "db-7.example") {
			t.Fatalf("%s on a remote session: %v", raw, err)
		}
		if _, err := remote.Run(context.Background(), json.RawMessage(raw)); !errors.Is(err, ErrNotApprovable) {
			t.Fatalf("Run did not refuse %s: %v", raw, err)
		}
	}
	for _, raw := range []string{`{"action":"list"}`, `{"action":"services"}`, `{"action":"inspect","id":"` + id + `"}`} {
		if err := remote.Precheck(json.RawMessage(raw)); err != nil {
			t.Fatalf("read-only %s refused: %v", raw, err)
		}
	}
	local, _ := localTools(t, e, nil)
	for _, path := range []string{"/etc/passwd", filepath.Join(filepath.Dir(target), "outside"), filepath.Join(target, ".ssh", "authorized_keys"), filepath.Join(target, "server.key")} {
		raw := mustJSON(t, RecoveryArguments{Action: "prepare", Changes: []recovery.Change{{Action: "create", Path: path}}})
		if err := local.Precheck(raw); !errors.Is(err, ErrNotApprovable) || !errors.Is(err, errRecoveryScope) {
			t.Fatalf("out-of-scope prepare %s: %v", path, err)
		}
	}
	if err := local.Precheck(json.RawMessage(`{"action":"snapshot_prepare","snapshot":"unknown"}`)); !errors.Is(err, ErrNotApprovable) {
		t.Fatalf("unknown snapshot target: %v", err)
	}
	if err := local.Precheck(json.RawMessage(`{"action":"apply"}`)); err == nil || errors.Is(err, ErrNotApprovable) {
		t.Fatalf("malformed call is an argument error, not a refusal: %v", err)
	}
}

// A mutation that ran but did not reach its success status is reported
// as Failed, with the persisted status.
func TestRecoveryRunReportsFailedOutcome(t *testing.T) {
	e, target := recoveryFixture(t)
	tool, _ := localTools(t, e, nil)
	path := filepath.Join(target, "config")
	writeFile(t, path, "old")
	op := prepareOp(t, e, recovery.Change{Action: "replace", Path: path, Content: "new"})
	if _, err := tool.Run(context.Background(), mustJSON(t, RecoveryArguments{Action: "apply", ID: op.ID, Digest: op.Digest})); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, "concurrent writer")
	res, err := tool.Run(context.Background(), mustJSON(t, RecoveryArguments{Action: "recover", ID: op.ID, Digest: op.Digest}))
	if err == nil || !res.Failed || !strings.Contains(res.FailDetail, recovery.RecoveryFailed) || !strings.Contains(res.Output, recovery.RecoveryFailed) {
		t.Fatalf("conflicting recover: %+v %v", res, err)
	}
}

func TestSSHActionsCannotMixAdaptersOrRewriteAPlan(t *testing.T) {
	id, digest := strings.Repeat("a", 32), strings.Repeat("b", 64)
	for _, raw := range []string{
		`{"action":"prepare","service":"nginx","ssh_service":"ssh"}`,
		`{"action":"apply_ssh","id":"` + id + `","digest":"` + digest + `","ssh_service":"different"}`,
		`{"action":"confirm_ssh","id":"` + id + `","digest":"` + digest + `","changes":[{"action":"delete","path":"/etc/passwd"}]}`,
		`{"action":"ssh_services","ssh_service":"ssh"}`,
	} {
		if _, err := decodeRecovery(json.RawMessage(raw)); err == nil {
			t.Fatalf("mixed SSH action accepted: %s", raw)
		}
	}
}

func TestSnapshotActionsAreExplicitAndConservativelyScoped(t *testing.T) {
	id, digest := strings.Repeat("a", 32), strings.Repeat("b", 64)
	for _, raw := range []string{`{"action":"snapshot_prepare","snapshot":"work","changes":[{"action":"delete","path":"/etc/passwd"}]}`, `{"action":"apply_snapshot","id":"` + id + `","digest":"` + digest + `","snapshot":"other"}`, `{"action":"snapshot_restore_prepare","id":"` + id + `","digest":"` + digest + `","service":"nginx"}`} {
		if _, err := decodeRecovery(json.RawMessage(raw)); err == nil {
			t.Fatalf("mixed action accepted: %s", raw)
		}
	}
}

func TestRecoveryDeleteCardIsTier2(t *testing.T) {
	e, target := recoveryFixture(t)
	path := filepath.Join(target, "obsolete")
	writeFile(t, path, "keep")
	op := prepareOp(t, e, recovery.Change{Action: "delete", Path: path})
	card := RecoveryCard("apply", op)
	if approval.EffectiveTier(card) != approval.Tier2 || approval.SalientTarget(card) != OperationLabel(op.Digest) {
		t.Fatalf("destructive recovery delete is not a confirmable Tier 2: %+v", card)
	}
}

// Output is masked before it is cut: a cut through a secret must not leave
// a fragment the mask no longer recognizes.
func TestRecoveryResultMasksBeforeTruncating(t *testing.T) {
	literal := "zq-recovery-output-secret-" + strings.Repeat("7", 12)
	if !secrets.RegisterLiteral(literal) {
		t.Fatal("literal not registered")
	}
	payload := map[string]string{"problem": "prefix " + literal + " suffix " + strings.Repeat("s", 256)}
	full, _ := json.Marshal(payload)
	limit := strings.Index(string(full), literal) + len(literal)/2
	out, err := recoveryResult(payload, limit, nil)
	if err != nil || !out.Truncated || strings.Contains(out.Output, literal[:len(literal)/2]) {
		t.Fatalf("secret fragment survived truncation: %+v %v", out, err)
	}
}

// Without an interactive working directory (the target side of a fleet
// session, or any caller that does not know one) every mutated path carries
// the unknown/critical effect, so a profile that denies those denies the
// change whatever the root.
func TestRecoveryEffectsWithoutWorkingDirectory(t *testing.T) {
	e, target := recoveryFixture(t)
	path := filepath.Join(target, "app.conf")
	writeFile(t, path, "old")
	op := prepareOp(t, e, recovery.Change{Action: "replace", Path: path, Content: "new"})
	unknown := func(s RecoverySession) bool {
		for _, effect := range recoveryOperationEffects("apply", op, s) {
			if effect.Setting == sp.SettingUnknownCommands && effect.Target == path {
				return true
			}
		}
		return false
	}
	if !unknown(RecoverySession{Local: true}) || !unknown(RecoverySession{Local: true, Home: target}) {
		t.Fatal("no unknown effect without a working directory")
	}
	// (macOS temp directories lie under /var, a critical tree.)
	if !shell.CriticalMutation(path, "") && unknown(RecoverySession{Local: true, WorkDir: target}) {
		t.Fatal("unknown effect inside the working directory")
	}
	if !unknown(RecoverySession{Local: true, WorkDir: filepath.Join(target, "elsewhere")}) {
		t.Fatal("no unknown effect outside the working directory")
	}
}

type failedRecoveryAudit struct{ authority.Authority }

func (failedRecoveryAudit) Audit(context.Context, authority.AuditEvent) error {
	return errors.New("injected sink failure")
}

func TestRecoveryOutcomeAuditWarning(t *testing.T) {
	e, target := recoveryFixture(t)
	tool, _ := localTools(t, e, failedRecoveryAudit{})
	path := filepath.Join(target, "config")
	writeFile(t, path, "old")
	op := prepareOp(t, e, recovery.Change{Action: "replace", Path: path, Content: "new"})
	var notice string
	ctx := WithOutcomeAuditWarning(t.Context(), func(warning string) { notice = warning })
	res, err := tool.Run(ctx, mustJSON(t, RecoveryArguments{Action: "apply", ID: op.ID, Digest: op.Digest}))
	if err != nil || res.Failed || !strings.Contains(res.Output, recovery.Committed) || !strings.Contains(res.Warning, "audit event not recorded") || notice != res.Warning {
		t.Fatalf("result=%+v err=%v", res, err)
	}
	got, err := e.Inspect(t.Context(), op.ID)
	if err != nil || got.Status != recovery.Committed {
		t.Fatalf("journal=%s err=%v", got.Status, err)
	}
}
