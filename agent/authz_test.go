package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/provider"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

// askLock escalates every call of one tool from allow to ask, the way the
// S3-06 post-taint lock will.
type askLock struct{ tool string }

func (l askLock) Gate(_ context.Context, c TaintCall, d sp.Decision) (sp.Decision, string) {
	if c.Tool == l.tool {
		return sp.DecisionAsk, "escalated by the test lock"
	}
	return d, ""
}

func swapLink(t *testing.T, link, target string) {
	t.Helper()
	_ = os.Remove(link)
	if err := os.Symlink(target, link); err != nil {
		t.Error(err)
	}
}

// A lock-escalated confined read has NeedsApproval == false in the shell
// tool's own preflight. Its approval must still be bound to a single-use
// grant: a target swapped while the prompt is open is re-reviewed, and the
// final run consumes the grant minted for what was shown.
func TestLockEscalatedShellReadIsGrantBound(t *testing.T) {
	requireSystem(t, "cat")
	f := newFixture(t, fixtureConfig{mode: config.SandboxRequired, sandbox: true},
		callTool("c1", "shell", `{"command":"cat f"}`), say("ok"))
	f.write(t, "work/a", "content a\n")
	f.write(t, "work/b", "content b\n")
	link := filepath.Join(f.work, "f")
	swapLink(t, link, "a")
	f.opts.TaintLock = askLock{tool: "shell"}
	calls := 0
	f.broker.decide = func(approval.Request) approval.Outcome {
		calls++
		if calls == 1 {
			swapLink(t, link, "b")
		}
		return approval.Approved
	}
	a := f.agent(t)
	f.run(t, a, "go")
	reqs := f.broker.requests()
	if len(reqs) != 2 || reqs[0].GrantDigest == reqs[1].GrantDigest {
		t.Fatalf("want a fresh review after the swap, got %d requests", len(reqs))
	}
	minted, consumed := f.auth.counts()
	if minted != 1 || len(consumed) != 1 || !consumed[0] {
		t.Fatalf("grants: minted %d consumed %v (the approved run must consume its grant)", minted, consumed)
	}
	out := lastToolResult(t, f.model.requests()[1])
	if !strings.Contains(out, "content b") || strings.Contains(out, "content a") {
		t.Fatalf("model told: %q", out)
	}
}

// A swap after the grant was minted (between mint and run) is caught by the
// shell tool's own consumption; the unconsumed grant is revoked and the
// command reviewed again.
func TestShellGrantRevokedWhenRunDoesNotConsumeIt(t *testing.T) {
	requireSystem(t, "cat")
	f := newFixture(t, fixtureConfig{mode: config.SandboxPreferred, sandbox: false},
		callTool("c1", "shell", `{"command":"cat f"}`), say("ok"))
	f.write(t, "work/a", "content a\n")
	f.write(t, "work/b", "content b\n")
	link := filepath.Join(f.work, "f")
	swapLink(t, link, "a")
	f.broker.decide = approveAll
	mints := 0
	f.auth.afterMint = func() {
		mints++
		if mints == 1 {
			swapLink(t, link, "b")
		}
	}
	a := f.agent(t)
	f.run(t, a, "go")
	if n := len(f.broker.requests()); n != 2 {
		t.Fatalf("broker requests: %d", n)
	}
	minted, consumed := f.auth.counts()
	if minted != 2 || len(consumed) != 2 || consumed[0] || !consumed[1] {
		t.Fatalf("grants: minted %d consumed %v", minted, consumed)
	}
	revoked := f.auth.revokedIDs()
	if len(revoked) == 0 || revoked[0] != f.auth.grants[0].ID {
		t.Fatalf("the unconsumed first grant was not revoked: revoked %v grants %v", revoked, f.auth.grants)
	}
	// The revoked grant can never be consumed, even if the state bounces back.
	if ok, err := f.auth.Authority.ConsumeGrant(t.Context(), f.auth.minted[0]); err != nil || ok {
		t.Fatalf("revoked grant consumable: %v %v", ok, err)
	}
	if out := lastToolResult(t, f.model.requests()[1]); !strings.Contains(out, "content b") {
		t.Fatalf("model told: %q", out)
	}
	for _, g := range f.auth.ttls {
		if g != DefaultGrantTTL || DefaultGrantTTL > 10*time.Second {
			t.Fatalf("grant ttl %v (default %v)", g, DefaultGrantTTL)
		}
	}
}

// tierBroker approves at a fixed tier regardless of the card.
type tierBroker struct {
	tier approval.Tier
	reqs int
}

func (b *tierBroker) Decide(_ context.Context, req approval.Request) (approval.Decision, error) {
	b.reqs++
	return approval.Decision{Outcome: approval.Approved, Tier: b.tier, Channel: "buggy"}, nil
}

func TestApprovalBelowRequiredTierFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		tier approval.Tier
		ok   bool
	}{
		{"tier0 for a tier1 card", approval.Tier0, false},
		{"tier1 for a tier1 card", approval.Tier1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, fixtureConfig{}, callTool("c1", "restart_demo", `{}`), say("ok"))
			restart := &fakeTool{name: "restart_demo", effects: []sp.Effect{{Setting: sp.SettingServiceChanges, Target: "demo.service"}}, card: reversibleCard("restart_demo")}
			f.register(t, reviewedTool{restart})
			b := &tierBroker{tier: tc.tier}
			f.opts.Broker = b
			f.run(t, f.agent(t), "go")
			if (restart.runCount() == 1) != tc.ok {
				t.Fatalf("runs %d", restart.runCount())
			}
			minted, _ := f.auth.counts()
			if (minted == 1) != tc.ok {
				t.Fatalf("minted %d", minted)
			}
			ev := f.auth.audited(authority.AuditApprovalDecided)
			if len(ev) != 1 || ev[0].Tier != tc.tier.String() || ev[0].Channel != "buggy" {
				t.Fatalf("approval audit: %+v", ev)
			}
			if !tc.ok {
				out := lastToolResult(t, f.model.requests()[1])
				if !strings.Contains(out, "not run") || !strings.Contains(out, "requires Tier 1") {
					t.Fatalf("model told: %q", out)
				}
			}
		})
	}
}

// The generic path re-derives effects before minting: a change during the
// prompt mints nothing.
func TestGenericDriftBeforeMintMintsNothing(t *testing.T) {
	f := newFixture(t, fixtureConfig{}, callTool("c1", "restart_demo", `{}`), say("ok"))
	var mu sync.Mutex
	target := "demo.service"
	restart := &fakeTool{name: "restart_demo", card: reversibleCard("restart_demo")}
	restart.effectsFn = func() []sp.Effect {
		mu.Lock()
		defer mu.Unlock()
		return []sp.Effect{{Setting: sp.SettingServiceChanges, Target: target}}
	}
	f.register(t, reviewedTool{restart})
	f.broker.decide = func(approval.Request) approval.Outcome {
		mu.Lock()
		target = "other.service"
		mu.Unlock()
		return approval.Approved
	}
	f.run(t, f.agent(t), "go")
	if minted, consumed := f.auth.counts(); minted != 0 || len(consumed) != 0 || restart.runCount() != 0 {
		t.Fatalf("drifted generic action: minted %d consumed %v runs %d", minted, consumed, restart.runCount())
	}
	if out := lastToolResult(t, f.model.requests()[1]); !strings.Contains(out, "changed after it was reviewed") {
		t.Fatalf("model told: %q", out)
	}
}

func TestResumedApprovalRechecksDigestBeforeConsumption(t *testing.T) {
	f := newFixture(t, fixtureConfig{}, callTool("c1", "restart_demo", `{}`), say("ok"))
	original := f.auth.Policy()
	current := original
	selection := sp.DefaultSelection()
	if err := selection.SetOverride(sp.SettingFileDelete, string(sp.DecisionDeny)); err != nil {
		t.Fatal(err)
	}
	changed, err := sp.Resolve(selection)
	if err != nil {
		t.Fatal(err)
	}
	local, err := authority.New(t.Context(), f.store, authority.Options{
		PolicyLoader: func() sp.EffectivePolicy { return current },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.auth.Authority = local
	tool := &fakeTool{name: "restart_demo", effects: []sp.Effect{{Setting: sp.SettingServiceChanges}}, card: reversibleCard("restart_demo")}
	f.register(t, reviewedTool{tool})

	var grant authority.Grant
	f.opts.ResumeApproval = func(_ context.Context, req approval.Request) (string, error) {
		if req.GrantDigest != grant.Digest {
			t.Fatal("approval scope did not match the pre-minted grant")
		}
		current = changed
		return grant.ID, nil
	}
	a := f.agent(t)
	scope := a.genericScope(tool.Name(), json.RawMessage(`{}`), tool.effects)
	grant, err = local.MintGrant(t.Context(), scope, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	f.run(t, a, "go")

	if minted, consumed := f.auth.counts(); minted != 0 || len(consumed) != 0 || tool.runCount() != 0 {
		t.Fatalf("policy drift after selecting a receipt: minted %d, consume calls %v, runs %d", minted, consumed, tool.runCount())
	}
	if out := lastToolResult(t, f.model.requests()[1]); !strings.Contains(out, "not run: the policy changed after approval") {
		t.Fatalf("model told: %q", out)
	}
	current = original
	consumed, err := local.ConsumeGrant(t.Context(), scope)
	if err != nil || consumed {
		t.Fatalf("drifted grant survived: consumed=%t, err=%v", consumed, err)
	}
	audit, err := os.ReadFile(filepath.Join(filepath.Dir(f.store.Path()), "audit.jsonl"))
	if err != nil || !strings.Contains(string(audit), `"kind":"grant.revoked"`) {
		t.Fatalf("grant revocation was not audited: %v, %s", err, audit)
	}

}

// recordingReviewer records the argument values Effects, Review and Run see.
type recordingReviewer struct {
	*fakeTool
	mu          sync.Mutex
	seen        []json.RawMessage
	reviews     int
	reviewErr   error
	dryRun      bool
	reviewedRun bool
}

func (r *recordingReviewer) note(args json.RawMessage) {
	r.mu.Lock()
	r.seen = append(r.seen, args)
	r.mu.Unlock()
}

func (r *recordingReviewer) Effects(args json.RawMessage) ([]sp.Effect, error) {
	r.note(args)
	return r.fakeTool.Effects(args)
}

func (r *recordingReviewer) Review(_ context.Context, args json.RawMessage) (approval.EffectCard, error) {
	r.note(args)
	r.mu.Lock()
	r.reviews++
	r.mu.Unlock()
	if r.reviewErr != nil {
		return approval.EffectCard{}, r.reviewErr
	}
	return approval.EffectCard{Summary: "preview", DryRun: r.dryRun, Reversibility: approval.Reversible, Confined: true,
		Target: approval.Target{Host: "localhost", Verified: true}}, nil
}

func (r *recordingReviewer) Run(ctx context.Context, args json.RawMessage) (tools.Result, error) {
	r.note(args)
	r.mu.Lock()
	r.reviewedRun = r.reviews > 0
	r.mu.Unlock()
	return r.fakeTool.Run(ctx, args)
}

func TestReviewerAlwaysReviewedWithTheSameArgs(t *testing.T) {
	f := newFixture(t, fixtureConfig{}, callTool("c1", "plan_tool", `{"x":1}`), say("ok"))
	tool := &recordingReviewer{fakeTool: &fakeTool{name: "plan_tool", effects: []sp.Effect{{Setting: sp.SettingReadCommands}}}}
	f.register(t, tool)
	f.run(t, f.agent(t), "go")
	if len(f.broker.requests()) != 0 {
		t.Fatal("allowed call prompted")
	}
	if tool.reviews != 1 || !tool.reviewedRun || tool.runCount() != 1 {
		t.Fatalf("reviews %d, reviewed before run %v, runs %d", tool.reviews, tool.reviewedRun, tool.runCount())
	}
	if len(tool.seen) != 3 {
		t.Fatalf("seen %d argument values", len(tool.seen))
	}
	for _, s := range tool.seen[1:] {
		if &s[0] != &tool.seen[0][0] {
			t.Fatal("Effects, Review and Run received different argument values")
		}
	}

	// A Review failure on the allow path fails closed.
	f = newFixture(t, fixtureConfig{}, callTool("c1", "plan_tool", `{}`), say("ok"))
	tool = &recordingReviewer{fakeTool: &fakeTool{name: "plan_tool", effects: []sp.Effect{{Setting: sp.SettingReadCommands}}}, reviewErr: errBoom}
	f.register(t, tool)
	f.run(t, f.agent(t), "go")
	if tool.runCount() != 0 {
		t.Fatal("ran although its review failed")
	}
}

func TestToolDryRunKeptOnlyForReadEffects(t *testing.T) {
	for _, tc := range []struct {
		name    string
		effects []sp.Effect
		dry     bool
	}{
		{"read-only plan", []sp.Effect{{Setting: sp.SettingReadCommands}}, true},
		{"mutation", []sp.Effect{{Setting: sp.SettingServiceChanges, Target: "demo"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, fixtureConfig{overrides: map[string]string{sp.SettingReadCommands: "ask"}}, callTool("c1", "plan_tool", `{}`), say("ok"))
			tool := &recordingReviewer{fakeTool: &fakeTool{name: "plan_tool", effects: tc.effects}, dryRun: true}
			f.register(t, tool)
			f.run(t, f.agent(t), "go")
			reqs := f.broker.requests()
			if len(reqs) != 1 {
				t.Fatalf("broker requests: %d", len(reqs))
			}
			c := reqs[0].Card
			if c.DryRun != tc.dry || c.Confined || c.Target.Verified || c.Tier < approval.Tier1 {
				t.Fatalf("card: %+v", c)
			}
		})
	}
}

func TestArgumentHygiene(t *testing.T) {
	bad := []string{
		`{"path":"a","path":"b"}`,
		`{"opts":{"x":1,"x":2}}`,
		`{"list":[{"k":1,"k":2}]}`,
		`{"path":"a","Path":"b"}`,
		`{"path":"a","path":"b"}`,
		"{\"path\":\"\xff\"}",
		`{"path":"a"} trailing`,
		`{"path":"a"}{"path":"b"}`,
	}
	var steps []step
	for i, args := range bad {
		steps = append(steps, callTool("c"+string(rune('a'+i)), "probe", args))
	}
	steps = append(steps, say("ok"))
	f := newFixture(t, fixtureConfig{}, steps...)
	probe := &fakeTool{name: "probe", effects: []sp.Effect{{Setting: sp.SettingReadCommands}}}
	f.register(t, probe)
	f.run(t, f.agent(t), "go")
	if probe.runCount() != 0 {
		t.Fatalf("malformed arguments ran %d times", probe.runCount())
	}
	for i, req := range f.model.requests()[1:] {
		if out := lastToolResult(t, req); !strings.Contains(out, "invalid arguments") {
			t.Fatalf("call %d (%s) told: %q", i, bad[i], out)
		}
	}
}

func TestGenericCardShowsFullArguments(t *testing.T) {
	long := strings.Repeat("abcdefghij", 60)
	args := `{"note": "` + long + `", "n": 1}`
	f := newFixture(t, fixtureConfig{}, callTool("c1", "restart_demo", args), callTool("c2", "raw_disk", args), say("ok"))
	f.register(t, &fakeTool{name: "restart_demo", effects: []sp.Effect{{Setting: sp.SettingServiceChanges, Target: "demo"}}})
	f.register(t, &fakeTool{name: "raw_disk", effects: []sp.Effect{{Setting: sp.SettingRawDeviceAccess, Target: "/dev/sda"}}})
	f.run(t, f.agent(t), "go")
	reqs := f.broker.requests()
	want := `{"note":"` + long + `","n":1}`
	if len(reqs) != 1 || reqs[0].Card.Command != want {
		t.Fatalf("card command: %q", reqs[0].Card.Command)
	}
	if ev := f.auth.audited(authority.AuditApprovalDecided); len(ev) != 1 || ev[0].Target != want {
		t.Fatalf("approval audit target: %+v", ev)
	}
	if ev := f.auth.audited(authority.AuditToolDenied); len(ev) != 1 || ev[0].Target != want {
		t.Fatalf("deny audit target: %+v", ev)
	}
}

func TestFailedResultIsNotASuccess(t *testing.T) {
	f := newFixture(t, fixtureConfig{}, callTool("c1", "probe", `{}`), say("ok"))
	f.register(t, &fakeTool{name: "probe", effects: []sp.Effect{{Setting: sp.SettingReadCommands}},
		result: tools.Result{Output: "a\nb\nc\n", Failed: true, FailDetail: "exit status 1"}})
	f.run(t, f.agent(t), "go")
	ev := f.finished()
	if len(ev) != 1 || ev[0].Status != ToolFailed || ev[0].Detail != "exit status 1" || ev[0].Lines != 3 {
		t.Fatalf("finished: %+v", ev)
	}
	if out := lastToolResult(t, f.model.requests()[1]); !strings.Contains(out, "status=failed") || !strings.Contains(out, "exit status 1") {
		t.Fatalf("model told: %q", out)
	}
}

func TestTruncatedAnswerIsAnError(t *testing.T) {
	f := newFixture(t, fixtureConfig{}, func(context.Context, provider.Request, func(provider.Event)) (provider.Response, error) {
		return provider.Response{Message: provider.Message{Content: "the answer is"}, FinishReason: "length"}, nil
	})
	res, err := f.agent(t).Run(t.Context(), "go")
	if !errors.Is(err, ErrIncompleteAnswer) || !strings.Contains(err.Error(), "cut off at the output limit") || res.Text != "the answer is" {
		t.Fatalf("length stop: %+v %v", res, err)
	}
	f = newFixture(t, fixtureConfig{}, func(context.Context, provider.Request, func(provider.Event)) (provider.Response, error) {
		return provider.Response{Message: provider.Message{Content: "x"}, FinishReason: "content_filter"}, nil
	})
	if _, err := f.agent(t).Run(t.Context(), "go"); !errors.Is(err, ErrIncompleteAnswer) || !strings.Contains(err.Error(), "content_filter") {
		t.Fatalf("filtered stop: %v", err)
	}
}

func TestStepLimitNamesTheLimit(t *testing.T) {
	loop := callTool("c", "noop", `{}`)
	f := newFixture(t, fixtureConfig{}, loop, loop)
	f.register(t, &fakeTool{name: "noop", effects: []sp.Effect{{Setting: sp.SettingReadCommands}}})
	f.opts.MaxSteps = 2
	_, err := f.agent(t).Run(t.Context(), "go")
	if !errors.Is(err, ErrStepLimit) || err.Error() != "reached the model-step limit after 2 requests" {
		t.Fatalf("step limit: %v", err)
	}
}

func TestOversizedArgumentsLeaveHistory(t *testing.T) {
	huge := `{"blob":"` + strings.Repeat("z", maxArgsBytes) + `"}`
	f := newFixture(t, fixtureConfig{}, callTool("c1", "probe", huge), say("ok"))
	f.register(t, &fakeTool{name: "probe", effects: []sp.Effect{{Setting: sp.SettingReadCommands}}})
	f.run(t, f.agent(t), "go")
	next := f.model.requests()[1]
	for _, m := range next.Messages {
		for _, c := range m.ToolCalls {
			if c.ID != "c1" || len(c.Arguments) > 512 || !json.Valid(c.Arguments) {
				t.Fatalf("history keeps the rejected call as %s (%d bytes)", c.ID, len(c.Arguments))
			}
		}
	}
	if totalBytes(next.Messages) > 64<<10 {
		t.Fatalf("request still %d bytes", totalBytes(next.Messages))
	}
}

func TestTrimOnlyElidesWhenSmaller(t *testing.T) {
	msgs := []provider.Message{
		{Role: provider.RoleSystem, Content: "system"},
		{Role: provider.RoleUser, Content: "q"},
		{Role: provider.RoleAssistant, ToolCalls: []provider.ToolCall{{ID: "1", Name: "t"}}},
		{Role: provider.RoleTool, ToolCallID: "1", Content: "ok"},
		{Role: provider.RoleAssistant, Content: strings.Repeat("a", 2000)},
		{Role: provider.RoleUser, Content: "q2"},
	}
	r, _ := trimContext(msgs, 5, totalBytes(msgs)-10)
	if r.elided != 0 {
		t.Fatalf("elided a result that was already smaller than the note: %+v", r)
	}
}

func TestToolPanicEndsTurnWithoutRetry(t *testing.T) {
	f := newFixture(t, fixtureConfig{}, func(context.Context, provider.Request, func(provider.Event)) (provider.Response, error) {
		return provider.Response{Message: provider.Message{ToolCalls: []provider.ToolCall{
			{ID: "c1", Name: "crashy", Arguments: json.RawMessage(`{}`)},
			{ID: "c2", Name: "crashy", Arguments: json.RawMessage(`{}`)},
		}}, FinishReason: "tool_calls"}, nil
	}, say("unreachable"))
	crashy := &fakeTool{name: "crashy", effects: []sp.Effect{{Setting: sp.SettingReadCommands}}, run: func(context.Context) (tools.Result, error) {
		panic("kaboom")
	}}
	f.register(t, crashy)
	a := f.agent(t)
	_, err := a.Run(t.Context(), "go")
	if !errors.Is(err, ErrToolCrashed) || crashy.runCount() != 1 || len(f.model.requests()) != 1 {
		t.Fatalf("panic: %v runs %d requests %d", err, crashy.runCount(), len(f.model.requests()))
	}
	if ev := f.auth.audited(authority.AuditToolCrashed); len(ev) != 1 || ev[0].ActionKind != "crashy" {
		t.Fatalf("crash audit: %+v", ev)
	}
	var tool []string
	for _, m := range a.messages {
		if m.Role == provider.RoleTool {
			tool = append(tool, m.Content)
		}
	}
	if len(tool) != 2 || !strings.Contains(tool[0], "the tool crashed; its outcome is unknown") || !strings.Contains(tool[1], "not run") {
		t.Fatalf("tool messages: %q", tool)
	}
	wantStatus(t, f, ToolCrashed, ToolSkipped)
}

func TestEveryCallStartsAndFinishesOnce(t *testing.T) {
	many := func(context.Context, provider.Request, func(provider.Event)) (provider.Response, error) {
		calls := []provider.ToolCall{
			{ID: "u", Name: "nope", Arguments: json.RawMessage(`{}`)},
			{ID: "b", Name: "noop", Arguments: json.RawMessage(`[1]`)},
			{ID: "d", Name: "raw_disk", Arguments: json.RawMessage(`{}`)},
			{ID: "o", Name: "noop", Arguments: json.RawMessage(`{}`)},
			{ID: "x", Name: "noop", Arguments: json.RawMessage(`{}`)},
			{ID: "y", Name: "noop", Arguments: json.RawMessage(`{}`)},
		}
		return provider.Response{Message: provider.Message{ToolCalls: calls}, FinishReason: "tool_calls"}, nil
	}
	f := newFixture(t, fixtureConfig{}, many)
	f.register(t, &fakeTool{name: "noop", effects: []sp.Effect{{Setting: sp.SettingReadCommands}}})
	f.register(t, &fakeTool{name: "raw_disk", effects: []sp.Effect{{Setting: sp.SettingRawDeviceAccess}}})
	f.opts.MaxToolCalls = 4
	_, err := f.agent(t).Run(t.Context(), "go")
	if !errors.Is(err, ErrToolCallLimit) {
		t.Fatalf("err %v", err)
	}
	f.evMu.Lock()
	defer f.evMu.Unlock()
	var seq []string
	for _, e := range f.events {
		switch e.Kind {
		case EventToolStarted:
			seq = append(seq, "s:"+e.Tool.CallID)
		case EventToolFinished:
			seq = append(seq, "f:"+e.Tool.CallID+":"+string(e.Tool.Status))
		}
	}
	want := "s:u f:u:error s:b f:b:error s:d f:d:denied s:o f:o:ok s:x f:x:skipped s:y f:y:skipped"
	if strings.Join(seq, " ") != want {
		t.Fatalf("event sequence:\n got %s\nwant %s", strings.Join(seq, " "), want)
	}
}

func TestPromptDumpFileRules(t *testing.T) {
	f := newFixture(t, fixtureConfig{}, say("hi"))
	open := func(path string) error {
		opts := f.opts
		opts.Model = provider.Model{Provider: f.model, ID: "m"}
		opts.PromptDumpPath = path
		a, err := New(opts)
		if err == nil {
			_ = a.Close()
		}
		return err
	}
	dir := t.TempDir()
	if err := open(filepath.Join(f.work, "dump.jsonl")); err == nil || !strings.Contains(err.Error(), "working directory") {
		t.Fatalf("dump inside the working directory: %v", err)
	}
	if err := open(filepath.Join(f.home, ".ssh", "dump.jsonl")); err == nil {
		t.Fatal("dump inside a protected directory accepted")
	}
	loose := filepath.Join(dir, "loose.jsonl")
	if err := os.WriteFile(loose, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := open(loose); !dumpPermsEnforced() {
		_ = err
	} else if err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("world-readable dump: %v", err)
	}
	target := filepath.Join(dir, "target.jsonl")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(target, link); err == nil {
		if err := open(link); err == nil {
			t.Fatal("dump through a symlink accepted")
		}
	}
	fresh := filepath.Join(dir, "fresh.jsonl")
	if err := open(fresh); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(fresh); err != nil || (dumpPermsEnforced() && info.Mode().Perm() != 0o600) {
		t.Fatalf("fresh dump: %v %v", info, err)
	}
}

func TestPromptDumpRequiresProtectedHome(t *testing.T) {
	f := newFixture(t, fixtureConfig{}, say("hi"))
	f.opts.Model = provider.Model{Provider: f.model, ID: "m"}
	f.opts.PromptDumpPath = filepath.Join(t.TempDir(), "dump.jsonl")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	empty := protected.New("")
	for _, set := range []*protected.Set{nil, &empty} {
		f.opts.Protected = set
		a, err := New(f.opts)
		if a != nil {
			_ = a.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "home") {
			t.Fatalf("dump accepted without a protected home: %v", err)
		}
	}
	if _, err := os.Stat(f.opts.PromptDumpPath); !os.IsNotExist(err) {
		t.Fatalf("dump path checked after creation: %v", err)
	}
}

func TestPromptDumpRecordsAdvisorCalls(t *testing.T) {
	f := newFixture(t, fixtureConfig{profile: sp.ProfileLLMAdvisor}, callTool("c1", "restart_demo", `{}`), say("ok"))
	f.register(t, reviewedTool{&fakeTool{name: "restart_demo", effects: []sp.Effect{{Setting: sp.SettingServiceChanges, Target: "demo"}}, card: reversibleCard("restart_demo")}})
	f.opts.Advisor = provider.Model{Provider: &scriptedProvider{steps: []step{say("a note")}}, ID: "fast-test"}
	dump := filepath.Join(t.TempDir(), "dump.jsonl")
	f.opts.PromptDumpPath = dump
	a := f.agent(t)
	f.run(t, a, "go")
	_ = a.Close()
	data, err := os.ReadFile(dump)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	roles := map[string]int{}
	for _, line := range lines {
		var rec struct {
			Role string `json:"role"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		roles[rec.Role]++
	}
	if roles["primary"] != 2 || roles["advisor"] != 1 {
		t.Fatalf("dump roles: %v", roles)
	}
}
