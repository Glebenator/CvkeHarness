package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

// scriptedBroker answers approval requests from a script and records them.
type scriptedBroker struct {
	t        *testing.T
	outcomes []approval.Outcome
	requests []approval.Request
}

func (b *scriptedBroker) Decide(_ context.Context, req approval.Request) (approval.Decision, error) {
	b.requests = append(b.requests, req)
	if len(b.outcomes) == 0 {
		b.t.Fatalf("unexpected approval request: %s", req.Card.Summary)
	}
	out := b.outcomes[0]
	b.outcomes = b.outcomes[1:]
	// An interactive Tier 2 approval re-types the salient target; without
	// one the request could not be approved at a prompt at all.
	if req.Card.Tier == approval.Tier2 && approval.SalientTarget(req.Card) == "" {
		return approval.Decision{Outcome: approval.Rejected, Tier: req.Card.Tier, Channel: "script"}, errors.New("no confirmable target on a Tier 2 card")
	}
	return approval.Decision{Outcome: out, Tier: req.Card.Tier, Channel: "script"}, nil
}

// dispatchOutcome is what the dispatcher would report.
type dispatchOutcome struct {
	status string // refused, error, denied, rejected, ok
	result Result
	err    error
	card   approval.EffectCard
}

// dispatchRecovery drives tool the way the agent loop's dispatcher does
// (agent/dispatch.go): Precheck, Effects, the policy verdict, then for ask
// Review -> broker -> audited approval -> MintGrant -> Effects again ->
// ConsumeGrant of the re-derived scope -> Run.
func dispatchRecovery(t *testing.T, auth authority.Authority, broker approval.Broker, tool Tool, args json.RawMessage) dispatchOutcome {
	t.Helper()
	ctx := context.Background()
	if pc, ok := tool.(Prechecker); ok {
		if err := pc.Precheck(args); err != nil {
			if errors.Is(err, ErrNotApprovable) {
				return dispatchOutcome{status: "refused", err: err}
			}
			return dispatchOutcome{status: "error", err: err}
		}
	}
	effects, err := tool.Effects(args)
	if err != nil {
		return dispatchOutcome{status: "error", err: err}
	}
	verdict := auth.Policy().Evaluate(effects)
	switch verdict.Decision {
	case sp.DecisionAllow:
		res, err := tool.Run(ctx, args)
		return dispatchOutcome{status: "ok", result: res, err: err}
	case sp.DecisionAsk:
	default:
		return dispatchOutcome{status: "denied", err: errors.New(strings.Join(verdict.Reasons, "; "))}
	}
	card, err := tool.(Reviewer).Review(ctx, args)
	if err != nil {
		return dispatchOutcome{status: "error", err: err}
	}
	card.Action, card.Effects = tool.Name(), effects
	if card.Target.Host == "" {
		card.Target.Host = "agent-host"
	}
	card.Tier = max(card.Tier, approval.Tier1)
	if card.SalientTarget == "" {
		card.SalientTarget = approval.SalientTarget(card)
	}
	card.Tier = approval.EffectiveTier(card)
	scope := func(effects []sp.Effect) authority.GrantScope {
		b, _ := json.Marshal(effects)
		sum := sha256.Sum256(b)
		return authority.GrantScope{AnalyzerVersion: "agent-generic/1", ActionKind: tool.Name(), Host: card.Target.Host, Principal: "tester", Cwd: "/", EffectDigest: hex.EncodeToString(sum[:]), Payload: args}
	}
	digest, err := auth.ScopeDigest(ctx, scope(effects))
	if err != nil {
		t.Fatal(err)
	}
	dec, err := broker.Decide(ctx, approval.Request{ID: "req", Card: card, Reason: strings.Join(verdict.Reasons, "; "), GrantDigest: digest, ExpiresAt: time.Now().Add(time.Minute)})
	if auditErr := auth.Audit(ctx, authority.AuditEvent{Kind: authority.AuditApprovalDecided, ActionKind: card.Action, Decision: string(dec.Outcome)}); auditErr != nil {
		t.Fatal(auditErr)
	}
	if err != nil || dec.Outcome != approval.Approved {
		return dispatchOutcome{status: "rejected", err: err, card: card}
	}
	if _, err := auth.MintGrant(ctx, scope(effects), time.Minute); err != nil {
		t.Fatal(err)
	}
	fresh, err := tool.Effects(args)
	if err != nil {
		return dispatchOutcome{status: "error", err: err, card: card}
	}
	consumed, err := auth.ConsumeGrant(ctx, scope(fresh))
	if err != nil || !consumed {
		return dispatchOutcome{status: "error", err: errors.Join(errors.New("grant not consumed"), err), card: card}
	}
	res, err := tool.Run(ctx, args)
	return dispatchOutcome{status: "ok", result: res, err: err, card: card}
}

type dispatchFixture struct {
	engine *recovery.Engine
	auth   authority.Authority
	root   string
	store  *state.Store
}

func newDispatchFixture(t *testing.T) dispatchFixture {
	t.Helper()
	if !recovery.Supported() {
		t.Skip("recovery executor is unsupported on this platform")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "srv")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(filepath.Join(base, "state", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	// The default policy allows filesystem.create outright; asking for it
	// makes every step of the journey reach the broker.
	policy := policyWith(t, map[string]string{sp.SettingFileCreate: "ask"})
	auth, err := authority.New(context.Background(), store, authority.Options{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := recovery.New(context.Background(), store, recovery.Options{Roots: []string{root}, Policy: policy.Hash})
	if err != nil {
		t.Fatal(err)
	}
	return dispatchFixture{engine: engine, auth: auth, root: root, store: store}
}

func (f dispatchFixture) tools(t *testing.T, session RecoverySession) *RecoveryManageTool {
	t.Helper()
	list, err := NewRecoveryTools(RecoveryToolsConfig{Engine: f.engine, Authority: f.auth, Session: session})
	if err != nil {
		t.Fatal(err)
	}
	return list[0].(*RecoveryManageTool)
}

func preparedFrom(t *testing.T, out dispatchOutcome) (id, digest string) {
	t.Helper()
	if out.status != "ok" || out.err != nil || out.result.Failed {
		t.Fatalf("prepare: %+v", out)
	}
	var op struct{ ID, Digest, Status string }
	if err := json.Unmarshal([]byte(out.result.Output), &op); err != nil || op.Status != recovery.Ready {
		t.Fatalf("prepare output %s: %v", out.result.Output, err)
	}
	return op.ID, op.Digest
}

// The model-to-approval journey through recovery_manage, as the agent loop
// will run it: prepare, an approved apply, an approval refusal that changes
// nothing, a Tier 2 restoration confirmed by the short operation label, and
// the refusal of every mutation while the session targets another host.
func TestRecoveryManageDispatcherJourney(t *testing.T) {
	f := newDispatchFixture(t)
	tool := f.tools(t, RecoverySession{Host: "lab-host", Local: true, WorkDir: filepath.Dir(f.root) + "/elsewhere"})
	broker := &scriptedBroker{t: t}
	conf := filepath.Join(f.root, "app.conf")
	if err := os.WriteFile(conf, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	// prepare -> approved apply.
	broker.outcomes = []approval.Outcome{approval.Approved}
	id, digest := preparedFrom(t, dispatchRecovery(t, f.auth, broker, tool, mustJSON(t, RecoveryArguments{Action: "prepare", Changes: []recovery.Change{{Action: "replace", Path: conf, Content: "new"}}})))
	out := dispatchRecovery(t, f.auth, broker, tool, mustJSON(t, RecoveryArguments{Action: "apply", ID: id, Digest: digest}))
	if out.status != "ok" || out.err != nil || out.result.Failed || !strings.Contains(out.result.Output, `"status":"committed"`) {
		t.Fatalf("approved apply: %+v", out)
	}
	if out.card.Target.Host != "lab-host" || approval.SalientTarget(out.card) != OperationLabel(digest) {
		t.Fatalf("apply card: %+v", out.card)
	}
	if got, _ := os.ReadFile(conf); string(got) != "new" {
		t.Fatalf("applied content %q", got)
	}

	// A rejected approval runs nothing and leaves no usable grant.
	created := filepath.Join(f.root, strings.Repeat("nested-directory-", 3), "created-by-the-model.conf")
	if err := os.MkdirAll(filepath.Dir(created), 0o700); err != nil {
		t.Fatal(err)
	}
	broker.outcomes = []approval.Outcome{approval.Rejected}
	createID, createDigest := preparedFrom(t, dispatchRecovery(t, f.auth, broker, tool, mustJSON(t, RecoveryArguments{Action: "prepare", Changes: []recovery.Change{{Action: "create", Path: created, Content: "x"}}})))
	applyCreate := mustJSON(t, RecoveryArguments{Action: "apply", ID: createID, Digest: createDigest})
	if out = dispatchRecovery(t, f.auth, broker, tool, applyCreate); out.status != "rejected" {
		t.Fatalf("rejected apply: %+v", out)
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Fatalf("rejected apply created the file: %v", err)
	}
	if out.card.Tier != approval.Tier1 {
		t.Fatalf("pure create card is %s", out.card.Tier)
	}

	// Approved this time; undoing the create is a delete (Tier 2), which the
	// operator confirms by the short label although the path is long.
	broker.outcomes = []approval.Outcome{approval.Approved, approval.Approved}
	if out = dispatchRecovery(t, f.auth, broker, tool, applyCreate); out.status != "ok" || out.err != nil || out.result.Failed {
		t.Fatalf("apply create: %+v", out)
	}
	out = dispatchRecovery(t, f.auth, broker, tool, mustJSON(t, RecoveryArguments{Action: "recover", ID: createID, Digest: createDigest}))
	if out.status != "ok" || out.err != nil || !strings.Contains(out.result.Output, `"status":"recovered"`) {
		t.Fatalf("recover create: %+v", out)
	}
	if len(created) <= 64 || out.card.Tier != approval.Tier2 || out.card.SalientTarget != OperationLabel(createDigest) {
		t.Fatalf("recover card: tier %s salient %q (path %d bytes)", out.card.Tier, out.card.SalientTarget, len(created))
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Fatalf("recover left the created file: %v", err)
	}

	// A remote session target: every mutation is refused before any card.
	remote := f.tools(t, RecoverySession{Host: "db-7.example", Local: false})
	requests := len(broker.requests)
	for _, args := range []RecoveryArguments{
		{Action: "prepare", Changes: []recovery.Change{{Action: "create", Path: filepath.Join(f.root, "remote"), Content: "x"}}},
		{Action: "recover", ID: id, Digest: digest},
	} {
		if out = dispatchRecovery(t, f.auth, broker, remote, mustJSON(t, args)); out.status != "refused" || !strings.Contains(out.err.Error(), "db-7.example") {
			t.Fatalf("%s on a remote session: %+v", args.Action, out)
		}
	}
	if len(broker.requests) != requests {
		t.Fatal("an approval card was shown for a refused call")
	}
	if got, _ := os.ReadFile(conf); string(got) != "new" {
		t.Fatalf("refused recover changed the target: %q", got)
	}
	if out = dispatchRecovery(t, f.auth, broker, remote, mustJSON(t, RecoveryArguments{Action: "inspect", ID: id})); out.status != "ok" || out.err != nil {
		t.Fatalf("read-only inspect on a remote session: %+v", out)
	}
}
