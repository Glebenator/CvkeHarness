package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/provider"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

func testAuthority(t *testing.T, s *Store, profile sp.Profile) authority.Authority {
	t.Helper()
	return testAuthorityWith(t, s, profile, nil)
}

func testAuthorityWith(t *testing.T, s *Store, profile sp.Profile, overrides map[string]string) authority.Authority {
	t.Helper()
	policy, err := sp.Resolve(&sp.Selection{Profile: profile, Version: sp.SchemaVersion, Overrides: overrides})
	check(t, err)
	auth, err := authority.New(t.Context(), s.db, authority.Options{Policy: policy, Now: s.now})
	check(t, err)
	return auth
}

type scriptedModel struct {
	calls []provider.ToolCall
}

func (*scriptedModel) Name() string { return "scripted" }
func (p *scriptedModel) Chat(_ context.Context, _ provider.Request, _ func(provider.Event)) (provider.Response, error) {
	if p.calls != nil {
		calls := p.calls
		p.calls = nil
		return provider.Response{Message: provider.Message{Role: provider.RoleAssistant, ToolCalls: calls}, FinishReason: "tool_calls"}, nil
	}
	return provider.Response{Message: provider.Message{Role: provider.RoleAssistant, Content: "Finished."}, FinishReason: "stop"}, nil
}

type countedTool struct {
	executions *int
	plan       string
}

func (countedTool) Name() string            { return "fake_write" }
func (countedTool) Description() string     { return "A test tool with an approvable effect" }
func (countedTool) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (countedTool) Effects(json.RawMessage) ([]sp.Effect, error) {
	return []sp.Effect{{Setting: sp.SettingFileOverwrite, Target: "fixture.txt"}}, nil
}
func (tool countedTool) Review(context.Context, json.RawMessage) (approval.EffectCard, error) {
	return approval.EffectCard{Summary: "Change the fixture", Reversibility: approval.Reversible, PlanDigest: tool.plan}, nil
}
func (tool countedTool) Run(context.Context, json.RawMessage) (tools.Result, error) {
	*tool.executions++
	return tools.Result{Output: "changed"}, nil
}

func agentAttempt(t *testing.T, s *Store, c Claim, auth authority.Authority, count *int, args ...string) error {
	t.Helper()
	return attemptWithTool(t, s, c, auth, countedTool{executions: count}, args...)
}

func attemptWithTool(t *testing.T, s *Store, c Claim, auth authority.Authority, tool countedTool, args ...string) error {
	t.Helper()
	broker, bound := s.NewBroker(c, auth)
	reg := tools.NewRegistry()
	check(t, reg.Register(tool))
	p := &scriptedModel{}
	for i, arg := range args {
		p.calls = append(p.calls, provider.ToolCall{ID: string(rune('a' + i)), Name: "fake_write", Arguments: json.RawMessage(arg)})
	}
	a, err := agent.New(agent.Options{Model: provider.Model{Provider: p, ID: "scripted"}, Registry: reg, Broker: broker,
		Authority: bound, ResumeApproval: broker.Resume, Unattended: true, Now: s.now})
	check(t, err)
	defer a.Close()
	out, err := a.Run(t.Context(), c.Job.Prompt)
	status := Succeeded
	if err != nil {
		status = Failed
	}
	check(t, s.complete(t.Context(), c, execution{status: status, Result: Result{Summary: out.Text,
		Usage: Usage{Steps: out.Steps, ToolCalls: out.ToolCalls}}}))
	return err
}

func onlyPending(t *testing.T, s *Store, auth authority.Authority) Approval {
	t.Helper()
	pending, err := s.Pending(t.Context())
	check(t, err)
	if len(pending) != 1 {
		t.Fatalf("pending = %+v", pending)
	}
	r, err := s.Review(t.Context(), pending[0].Request.ID, auth)
	check(t, err)
	return r
}

var yes = approval.Decision{Outcome: approval.Approved, Tier: approval.Tier1, Channel: "test"}

func TestTwoApprovalsReplayAndConsumeOnceEach(t *testing.T) {
	s, clock := setup(t)
	auth := testAuthority(t, s, sp.ProfileReasonable)
	job := add(t, s, "one shot", "at 2030-01-01T00:00:00Z")
	orig := take(t, s, "worker:1:initial")
	executions := 0
	args := `{"value":"secret=sk-exampleabcdefghijklmnopq"}`
	if err := agentAttempt(t, s, orig, auth, &executions, args, `{"value":"second"}`); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatalf("initial run did not stop at approval: %v", err)
	}
	if r := last(t, s, job.ID); r.Status != WaitingApproval || r.Usage.ToolCalls != 1 || executions != 0 {
		t.Fatalf("initial run = %+v, executed %d times", r, executions)
	}
	a := onlyPending(t, s, auth)
	if a.Request.Card.Command == "secret=sk-exampleabcdefghijklmnopq" {
		t.Fatal("unmasked card")
	}
	clock.advance(2 * time.Minute)
	check(t, s.Decide(t.Context(), a, yes, auth))
	replay := take(t, s, "worker:1:replay")
	if replay.RunID != orig.RunID {
		t.Fatal("approved one-shot was not resumed")
	}
	if err := agentAttempt(t, s, replay, auth, &executions, args, `{"value":"second"}`); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatalf("second action should require a new approval: %v", err)
	}
	if executions != 1 {
		t.Fatalf("approved action executed %d times", executions)
	}
	var num, consumed int
	check(t, s.db.QueryRow(t.Context(), `SELECT count(*),sum(consumed) FROM authority_grants`).Scan(&num, &consumed))
	if num != 1 || consumed != 1 {
		t.Fatalf("grants = %d, consumed = %d", num, consumed)
	}
	next := onlyPending(t, s, auth)
	if next.Request.ID == a.Request.ID || next.Request.GrantDigest == a.Request.GrantDigest {
		t.Fatalf("distinct actions shared a request or scope: %+v", next)
	}
	check(t, s.Decide(t.Context(), next, yes, auth))
	replay = take(t, s, "worker:1:second")
	if replay.RunID != orig.RunID {
		t.Fatal("replay changed run ID")
	}
	check(t, agentAttempt(t, s, replay, auth, &executions, args, `{"value":"second"}`))
	if r := last(t, s, job.ID); r.Status != Succeeded || executions != 2 {
		t.Fatalf("final run = %+v, executions = %d", r, executions)
	}
	check(t, s.db.QueryRow(t.Context(), `SELECT count(*),sum(consumed) FROM authority_grants`).Scan(&num, &consumed))
	if num != 2 || consumed != 2 {
		t.Fatalf("grants = %d, consumed = %d", num, consumed)
	}
}

func TestExpiredAndChangedPolicyInvalidateWaitingRuns(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code ErrorCode
	}{
		{"expired", ErrExpired, CodeExpired}, {"policy", ErrPolicyChanged, CodePolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, clock := setup(t)
			auth := testAuthority(t, s, sp.ProfileReasonable)
			j := add(t, s, tc.name, "at 2030-01-01T00:00:00Z")
			c := take(t, s, "worker:1:first")
			count := 0
			if err := agentAttempt(t, s, c, auth, &count, `{}`); !errors.Is(err, agent.ErrApprovalDeferred) {
				t.Fatal(err)
			}
			a := onlyPending(t, s, auth)
			if a.PolicyHash() != auth.Policy().Hash {
				t.Fatalf("pending card policy %q, reviewed under %q", a.PolicyHash(), auth.Policy().Hash)
			}
			if tc.name == "expired" {
				clock.advance(authority.MaxGrantTTL)
			} else {
				auth = testAuthority(t, s, sp.ProfileExtraStrict)
				// The drift a caller can flag before Decide refuses it.
				if a.PolicyHash() == auth.Policy().Hash {
					t.Fatal("policy change not visible on the pending card")
				}
			}
			if err := s.Decide(t.Context(), a, yes, auth); !errors.Is(err, tc.err) {
				t.Fatalf("decision error = %v", err)
			}
			if r := last(t, s, j.ID); r.Status != Cancelled || r.ErrorCode != tc.code {
				t.Fatalf("run = %+v", r)
			}
			var grants int
			check(t, s.db.QueryRow(t.Context(), `SELECT count(*) FROM authority_grants`).Scan(&grants))
			if grants != 0 || count != 0 {
				t.Fatalf("unexpected grant or action: %d, %d", grants, count)
			}
		})
	}
}

func TestChangedActionRequestsNewApproval(t *testing.T) {
	s, _ := setup(t)
	auth := testAuthority(t, s, sp.ProfileReasonable)
	add(t, s, "changed", "at 2030-01-01T00:00:00Z")
	c := take(t, s, "worker:1:first")
	count := 0
	if err := agentAttempt(t, s, c, auth, &count, `{"path":"first"}`); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatal(err)
	}
	old := onlyPending(t, s, auth)
	check(t, s.Decide(t.Context(), old, yes, auth))
	c = take(t, s, "worker:1:replay")
	if err := agentAttempt(t, s, c, auth, &count, `{"path":"second"}`); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatal(err)
	}
	if count != 0 || onlyPending(t, s, auth).Request.GrantDigest == old.Request.GrantDigest {
		t.Fatal("changed action inherited earlier approval")
	}
}

func TestChangedPlanOrPolicyRequiresNewApprovalOnReplay(t *testing.T) {
	for _, change := range []string{"plan", "policy"} {
		t.Run(change, func(t *testing.T) {
			s, _ := setup(t)
			ctx := t.Context()
			auth := testAuthority(t, s, sp.ProfileReasonable)
			add(t, s, change, "at 2030-01-01T00:00:00Z")
			executions := 0
			tool := countedTool{executions: &executions, plan: strings.Repeat("a", 64)}
			attempt := func(owner string) error {
				t.Helper()
				return attemptWithTool(t, s, take(t, s, owner), auth, tool, `{}`)
			}
			if err := attempt("worker:1:initial"); !errors.Is(err, agent.ErrApprovalDeferred) {
				t.Fatalf("initial run: %v", err)
			}
			old := onlyPending(t, s, auth)
			check(t, s.Decide(ctx, old, yes, auth))

			switch change {
			case "plan":
				tool.plan = strings.Repeat("b", 64)
			case "policy":
				selection := sp.DefaultSelection()
				check(t, selection.SetOverride(sp.SettingFileDelete, string(sp.DecisionDeny)))
				policy, err := sp.Resolve(selection)
				check(t, err)
				// The overwrite still requires approval under the new policy.
				auth, err = authority.New(ctx, s.db, authority.Options{Policy: policy, Now: s.now})
				check(t, err)
			}

			if err := attempt("worker:1:changed"); !errors.Is(err, agent.ErrApprovalDeferred) {
				t.Fatalf("changed run: %v", err)
			}
			next := onlyPending(t, s, auth)
			if next.Request.ID == old.Request.ID || next.Request.GrantDigest == old.Request.GrantDigest || next.Request.Card.PlanDigest != tool.plan {
				t.Fatal("replacement request did not bind the current scope and plan")
			}
			var consumed int
			check(t, s.db.QueryRow(ctx, `SELECT consumed FROM authority_grants`).Scan(&consumed))
			if consumed != 0 || executions != 0 {
				t.Fatalf("stale grant consumed %d times, tool ran %d times", consumed, executions)
			}

			check(t, s.Decide(ctx, next, yes, auth))
			check(t, attempt("worker:1:fresh"))
			check(t, s.db.QueryRow(ctx, `SELECT sum(consumed) FROM authority_grants`).Scan(&consumed))
			if consumed != 1 || executions != 1 {
				t.Fatalf("after fresh approval, consumed %d grants and ran tool %d times", consumed, executions)
			}
		})
	}
}

func TestEditedApprovalCardFailsVerification(t *testing.T) {
	s, _ := setup(t)
	auth := testAuthority(t, s, sp.ProfileReasonable)
	add(t, s, "tamper", "at 2030-01-01T00:00:00Z")
	c := take(t, s, "worker:1:first")
	count := 0
	if err := agentAttempt(t, s, c, auth, &count, `{}`); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatal(err)
	}
	a := onlyPending(t, s, auth)
	_, err := s.db.Exec(t.Context(), `UPDATE scheduler_approvals SET request=json_set(request,'$.card.summary','Read a fixture') WHERE id=?`, a.Request.ID)
	check(t, err)
	if err := s.Decide(t.Context(), a, yes, auth); !errors.Is(err, errInvalidApproval) {
		t.Fatalf("modified card was not rejected: %v", err)
	}
}

func TestApprovalLimitClosesRun(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	auth := testAuthority(t, s, sp.ProfileReasonable)
	job := add(t, s, "limit", "at 2030-01-01T00:00:00Z")
	c := take(t, s, "first")
	executions := 0
	if err := agentAttempt(t, s, c, auth, &executions, `{}`); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatal(err)
	}
	first := onlyPending(t, s, auth)
	check(t, s.Decide(ctx, first, yes, auth))
	c = take(t, s, "second")
	b, _ := s.NewBrokerWithLimit(c, auth, 1)
	req := first.Request
	req.ID = "second-request"
	req.GrantDigest = "other-digest"
	r := execute(ctx, func(ctx context.Context, _ Claim) (Result, error) {
		_, err := b.Decide(ctx, req)
		return Result{}, err
	}, c)
	check(t, s.complete(ctx, c, r))
	if got := last(t, s, job.ID); got.Status != Failed || got.ErrorCode != CodeApprovalLimit {
		t.Fatalf("run = %+v", got)
	}
}

func TestRefusalPersistsAcrossApprovalReplay(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	auth := testAuthority(t, s, sp.ProfileReasonable)
	job := add(t, s, "refusal", "at 2030-01-01T00:00:00Z")
	c := take(t, s, "first")
	b, _ := s.NewBroker(c, auth)
	_, err := b.Decide(ctx, approval.Request{ID: "card", GrantDigest: strings.Repeat("a", 64), ExpiresAt: s.now().Add(time.Minute)})
	check(t, err)
	check(t, s.complete(ctx, c, execution{status: Failed, code: CodeApproval, Result: Result{Refusals: 1}}))
	check(t, s.Decide(ctx, onlyPending(t, s, auth), approval.Decision{Outcome: approval.Approved, Tier: approval.Tier2}, auth))
	c = take(t, s, "replay")
	notified := false
	c.notify = func(event Notification) {
		raw, err := json.Marshal(event)
		check(t, err)
		notified = strings.Contains(string(raw), `"status":"completed_with_refusals","reason_code":"action_refused"`)
	}
	check(t, s.complete(ctx, c, execution{status: Succeeded, Result: Result{Summary: "Both actions done."}}))
	got := last(t, s, job.ID)
	if got.Status != CompletedWithRefusals || got.ErrorCode != CodeRefused || !notified {
		t.Fatalf("run = %+v, refusal notification = %t", got, notified)
	}
	if want := `Completed with 1 refused action. Model summary: "Both actions done."`; got.Summary != want {
		t.Fatalf("summary = %q, want %q", got.Summary, want)
	}
}

func TestEditedActionResultFailsClosedOnReplay(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	auth := testAuthority(t, s, sp.ProfileReasonable)
	job := add(t, s, "tamper", "at 2030-01-01T00:00:00Z")
	c := take(t, s, "first")
	executions := 0
	const first, second = `{}`, `{"other":true}`
	if err := agentAttempt(t, s, c, auth, &executions, first, second); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatal(err)
	}
	check(t, s.Decide(ctx, onlyPending(t, s, auth), yes, auth))
	c = take(t, s, "second")
	if err := agentAttempt(t, s, c, auth, &executions, first, second); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatal(err)
	}
	_, err := s.db.Exec(ctx, `UPDATE scheduler_actions SET result=cast('{}' as blob) WHERE run_id=?`, c.RunID)
	check(t, err)
	check(t, s.Decide(ctx, onlyPending(t, s, auth), yes, auth))
	c = take(t, s, "third")
	err = agentAttempt(t, s, c, auth, &executions, first, second)
	var refusal runRefusal
	if !errors.As(err, &refusal) || refusal.code != CodeActionReplay || executions != 1 {
		t.Fatalf("replayed edited result: %v, executions %d, run %+v", err, executions, last(t, s, job.ID))
	}
}

// dirTool makes or removes one directory: {"op":"mkdir"} or {"op":"rmdir"}.
type dirTool struct {
	countedTool
	path string
}

func (tool dirTool) Run(_ context.Context, args json.RawMessage) (tools.Result, error) {
	*tool.executions++
	var in struct{ Op string }
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.Result{}, err
	}
	if in.Op == "mkdir" {
		return tools.Result{Output: in.Op}, os.Mkdir(tool.path, 0o700)
	}
	return tools.Result{Output: in.Op}, os.Remove(tool.path)
}

// I2: an identical repeated call is never answered from an earlier call's
// journaled result. mkdir A; rmdir A; mkdir A runs three times on three
// approvals, and A exists at the end.
func TestIdenticalRepeatedActionNeedsItsOwnApproval(t *testing.T) {
	s, _ := setup(t)
	auth := testAuthority(t, s, sp.ProfileReasonable)
	job := add(t, s, "mkdir twice", "at 2030-01-01T00:00:00Z")
	dir := filepath.Join(t.TempDir(), "A")
	executions := 0
	attempt := func(owner string) error {
		t.Helper()
		c := take(t, s, owner)
		broker, bound := s.NewBroker(c, auth)
		reg := tools.NewRegistry()
		check(t, reg.Register(dirTool{countedTool{executions: &executions}, dir}))
		p := &scriptedModel{}
		for i, op := range []string{"mkdir", "rmdir", "mkdir"} {
			p.calls = append(p.calls, provider.ToolCall{ID: fmt.Sprint(i), Name: "fake_write", Arguments: json.RawMessage(`{"op":"` + op + `"}`)})
		}
		a, err := agent.New(agent.Options{Model: provider.Model{Provider: p, ID: "scripted"}, Registry: reg, Broker: broker,
			Authority: bound, ResumeApproval: broker.Resume, Unattended: true, Now: s.now})
		check(t, err)
		defer a.Close()
		out, err := a.Run(t.Context(), c.Job.Prompt)
		status := Succeeded
		if err != nil {
			status = Failed
		}
		check(t, s.complete(t.Context(), c, execution{status: status, Result: Result{Summary: out.Text,
			Usage: Usage{Steps: out.Steps, ToolCalls: out.ToolCalls}}}))
		return err
	}
	for i := range 3 {
		if err := attempt(fmt.Sprintf("worker:1:%d", i)); !errors.Is(err, agent.ErrApprovalDeferred) {
			t.Fatalf("attempt %d did not stop for approval %d: %v (executions %d)", i, i+1, err, executions)
		}
		if executions != i {
			t.Fatalf("attempt %d executed %d actions, want %d", i, executions, i)
		}
		check(t, s.Decide(t.Context(), onlyPending(t, s, auth), yes, auth))
	}
	check(t, attempt("worker:1:final"))
	if r := last(t, s, job.ID); r.Status != Succeeded || executions != 3 {
		t.Fatalf("final run = %+v, executions = %d", r, executions)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Fatalf("A after mkdir; rmdir; mkdir: %v", err)
	}
	var num, consumed int
	check(t, s.db.QueryRow(t.Context(), `SELECT count(*),sum(consumed) FROM authority_grants`).Scan(&num, &consumed))
	if num != 3 || consumed != 3 {
		t.Fatalf("grants = %d, consumed = %d", num, consumed)
	}
}

// A policy allow is not an approval while approval.allowed_changes is ask:
// under minimal (filesystem.overwrite allowed) an unattended job, even one
// pinned with --allow-mutations, queues the change and runs it only once
// approved, with its grant consumed.
func TestAllowedMutationQueuesUnattended(t *testing.T) {
	s, _ := setup(t)
	auth := testAuthorityWith(t, s, sp.ProfileMinimal, map[string]string{sp.SettingAllowedChanges: sp.AllowedChangesAsk})
	if d := auth.Policy().Evaluate([]sp.Effect{{Setting: sp.SettingFileOverwrite, Target: "fixture.txt"}}).Decision; d != sp.DecisionAllow {
		t.Fatalf("minimal decides %s; the regression needs a policy allow", d)
	}
	job := add(t, s, "one shot", "at 2030-01-01T00:00:00Z")
	orig := take(t, s, "worker:1:initial")
	executions := 0
	if err := agentAttempt(t, s, orig, auth, &executions, `{"value":"x"}`); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatalf("allowed mutation did not stop at approval: %v", err)
	}
	if r := last(t, s, job.ID); r.Status != WaitingApproval || executions != 0 {
		t.Fatalf("initial run = %+v, executed %d times", r, executions)
	}
	check(t, s.Decide(t.Context(), onlyPending(t, s, auth), yes, auth))
	check(t, agentAttempt(t, s, take(t, s, "worker:1:replay"), auth, &executions, `{"value":"x"}`))
	var num, consumed int
	check(t, s.db.QueryRow(t.Context(), `SELECT count(*),sum(consumed) FROM authority_grants`).Scan(&num, &consumed))
	if r := last(t, s, job.ID); r.Status != Succeeded || executions != 1 || num != 1 || consumed != 1 {
		t.Fatalf("final run = %+v, executions %d, grants %d consumed %d", r, executions, num, consumed)
	}
}

func TestMinimalRunsAllowedMutationUnattended(t *testing.T) {
	s, _ := setup(t)
	auth := testAuthority(t, s, sp.ProfileMinimal)
	job := add(t, s, "one shot", "at 2030-01-01T00:00:00Z")
	executions := 0
	check(t, agentAttempt(t, s, take(t, s, "worker:1:initial"), auth, &executions, `{"value":"x"}`))
	var num int
	check(t, s.db.QueryRow(t.Context(), `SELECT count(*) FROM authority_grants`).Scan(&num))
	pending, err := s.Pending(t.Context())
	check(t, err)
	if r := last(t, s, job.ID); r.Status != Succeeded || executions != 1 || num != 0 || len(pending) != 0 {
		t.Fatalf("run = %+v, executions %d, grants %d, pending %d", r, executions, num, len(pending))
	}
}
