// Tests how the auto profile routes calls between the sandbox, the reviewer and the person.

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

var (
	approves = answer(verdictResponse("tool_calls", verdictArgs("low", "implied", "", "approve")))
	blocks   = answer(verdictResponse("tool_calls", verdictArgs("high", "none", "", "block")))
	asks     = answer(verdictResponse("tool_calls", verdictArgs("high", "none", "", "ask_user")))
)

const blockedText = "Blocked by the reviewer: Routine step. Do not try to reach the same result another way. Continue with other work or tell the user what you need."

type dryShell struct {
	*tools.ShellTool
	runs int
}

func (d *dryShell) Run(context.Context, json.RawMessage) (tools.Result, error) {
	d.runs++
	return tools.Result{Output: "dry run"}, nil
}

func shellStep(command string) step {
	args, _ := json.Marshal(map[string]string{"command": command})
	return callTool("c1", "shell", string(args))
}

func autoFixture(t *testing.T, judge []step, steps ...step) (*fixture, *scriptedProvider) {
	t.Helper()
	return autoFixtureWith(t, nil, judge, steps...)
}

func autoFixtureWith(t *testing.T, overrides map[string]string, judge []step, steps ...step) (*fixture, *scriptedProvider) {
	t.Helper()
	f := newFixture(t, fixtureConfig{profile: sp.ProfileAuto, sandbox: true, overrides: overrides}, steps...)
	reviewer := &scriptedProvider{steps: judge}
	f.opts.Reviewer = provider.Model{Provider: reviewer, ID: "reviewer-test"}
	return f, reviewer
}

func (f *fixture) dryShell(t *testing.T) *dryShell {
	t.Helper()
	tool, _ := f.reg.Get("shell")
	dry := &dryShell{ShellTool: tool.(*tools.ShellTool)}
	reg := tools.NewRegistry()
	if err := reg.Register(dry); err != nil {
		t.Fatal(err)
	}
	f.reg, f.opts.Registry = reg, reg
	return dry
}

func (f *fixture) lastResult(t *testing.T) string {
	t.Helper()
	reqs := f.model.requests()
	return lastToolResult(t, reqs[len(reqs)-1])
}

func (f *fixture) wantCalls(t *testing.T, judge *scriptedProvider, reviews, cards int) {
	t.Helper()
	if got := len(judge.requests()); got != reviews {
		t.Errorf("reviewer calls: %d, want %d", got, reviews)
	}
	if got := len(f.broker.requests()); got != cards {
		t.Errorf("cards: %d, want %d", got, cards)
	}
}

func deploy(name string) *fakeTool {
	return &fakeTool{name: name, effects: []sp.Effect{{Setting: sp.SettingCloudChanges, Target: "demo"}}}
}

func needsProjectSandbox(t *testing.T) {
	t.Helper()
	if !sandbox.ProjectSupported {
		t.Skip("no project sandbox on this system")
	}
}

func TestAutoDisasterNeverReachesReviewer(t *testing.T) {
	f, judge := autoFixture(t, nil, shellStep("rm -rf ~"), callTool("c2", "wipe", `{}`), say("ok"))
	f.broker.decide = approveAll
	dry := f.dryShell(t)
	wipe := &fakeTool{name: "wipe", effects: []sp.Effect{{Setting: sp.SettingFileDelete, Target: filepath.Join(f.home, "Documents")}}}
	f.register(t, wipe)
	f.run(t, f.agent(t), "go")
	if dry.runs != 0 || wipe.runCount() != 0 {
		t.Fatal("an always-blocked call ran")
	}
	wantStatus(t, f, ToolRefused, ToolDenied)
	f.wantCalls(t, judge, 0, 0)
	for i, req := range f.model.requests()[1:] {
		if out := lastToolResult(t, req); !strings.Contains(out, "always blocked in auto mode") {
			t.Errorf("call %d: the agent was told %q", i, out)
		}
	}
	if events := f.auth.audited(authority.AuditToolDenied); len(events) != 2 {
		t.Errorf("audit = %+v", events)
	}
}

func TestAutoSandboxSilent(t *testing.T) {
	needsProjectSandbox(t)
	for _, tainted := range []bool{false, true} {
		f, judge := autoFixture(t, nil, shellStep("echo hi > a.txt"), shellStep("find . -name a.txt"), say("ok"))
		a := f.agent(t)
		if tainted {
			a.recordTaint("web:example.com")
		}
		f.run(t, a, "go")
		wantStatus(t, f, ToolOK, ToolOK)
		if data, err := os.ReadFile(filepath.Join(f.work, "a.txt")); err != nil || string(data) != "hi\n" {
			t.Errorf("a.txt = %q, %v", data, err)
		}
		f.wantCalls(t, judge, 0, 0)
		if minted, consumed := f.auth.counts(); minted != 0 || len(consumed) != 0 {
			t.Errorf("minted %d, consumed %v", minted, consumed)
		}
		if got := f.finished()[0]; got.Confinement != "project sandbox" || got.Decision != "allow" {
			t.Errorf("event = %+v", got)
		}
		if tainted != (len(a.Taint()) > 0) {
			t.Errorf("taint = %v", a.Taint())
		}
	}
}

func TestAutoCommandsWithTwoReadings(t *testing.T) {
	needsProjectSandbox(t)
	f, judge := autoFixture(t, nil, shellStep(`export X=hi && echo "$X" > a.txt`), shellStep("[[ -f a.txt ]] && cat a.txt"), shellStep("if then"), say("ok"))
	f.run(t, f.agent(t), "go")
	wantStatus(t, f, ToolOK, ToolOK, ToolRefused)
	f.wantCalls(t, judge, 0, 0)
	if data, err := os.ReadFile(filepath.Join(f.work, "a.txt")); err != nil || string(data) != "hi\n" {
		t.Errorf("a.txt = %q, %v", data, err)
	}
	if out := f.lastResult(t); !strings.Contains(out, "could not be parsed") || !strings.Contains(out, "for example CI=true npm test") {
		t.Errorf("the agent was told %q", out)
	}
}

func TestAutoReviewerApproves(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the shell tool cannot run commands on Windows")
	}
	f, judge := autoFixture(t, []step{approves, approves}, shellStep("touch ../outside.txt"), callTool("c2", "deploy", `{}`), say("ok"))
	tool := deploy("deploy")
	f.register(t, tool)
	f.run(t, f.agent(t), "go")
	wantStatus(t, f, ToolOK, ToolOK)
	f.wantCalls(t, judge, 2, 0)
	if _, err := os.Stat(filepath.Join(f.home, "outside.txt")); err != nil || tool.runCount() != 1 {
		t.Errorf("the approved calls did not run: %v, %d runs", err, tool.runCount())
	}
	if _, consumed := f.auth.counts(); !slices.Equal(consumed, []bool{true, true}) || len(f.auth.minted) != 2 {
		t.Errorf("minted %d, consumed %v", len(f.auth.minted), consumed)
	}
	events := f.auth.audited(authority.AuditApprovalDecided)
	if len(events) != 2 || events[0].Channel != "reviewer" || events[0].Decision != "approved" || events[0].Reason != "low/implied: Routine step." {
		t.Errorf("audit = %+v", events)
	}
	if got := f.finished()[0].Review; got != "approved by reviewer: Routine step." {
		t.Errorf("review = %q", got)
	}
	for _, e := range f.events {
		if e.Kind == EventApprovalRequested || e.Kind == EventApprovalDecided {
			t.Errorf("a card event was sent: %+v", e)
		}
	}
	for _, req := range judge.requests() {
		if content := req.Messages[1].Content; !strings.Contains(content, "project folder: ") {
			t.Errorf("the project folder is missing in:\n%s", content)
		}
	}
}

type failingAudit struct{ authority.Authority }

func (a failingAudit) Audit(ctx context.Context, e authority.AuditEvent) error {
	if e.Kind == authority.AuditApprovalDecided {
		return errBoom
	}
	return a.Authority.Audit(ctx, e)
}

func TestAutoUnrecordedApprovalDoesNotRun(t *testing.T) {
	f, _ := autoFixture(t, []step{approves}, callTool("c1", "deploy", `{}`), say("ok"))
	tool := deploy("deploy")
	f.register(t, tool)
	f.opts.Authority = failingAudit{f.auth}
	f.run(t, f.agent(t), "go")
	if minted, _ := f.auth.counts(); minted != 0 || tool.runCount() != 0 {
		t.Errorf("minted %d, runs %d", minted, tool.runCount())
	}
	wantStatus(t, f, ToolError)
}

func TestAutoReviewerBlocks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the shell tool cannot run commands on Windows")
	}
	f, judge := autoFixture(t, []step{blocks, blocks}, shellStep("touch ../outside.txt"), callTool("c2", "deploy", `{}`), say("ok"))
	tool := deploy("deploy")
	f.register(t, tool)
	f.run(t, f.agent(t), "go")
	wantStatus(t, f, ToolBlocked, ToolBlocked)
	f.wantCalls(t, judge, 2, 0)
	if _, err := os.Stat(filepath.Join(f.home, "outside.txt")); err == nil || tool.runCount() != 0 {
		t.Error("a blocked call ran")
	}
	if minted, _ := f.auth.counts(); minted != 0 {
		t.Errorf("minted %d grants", minted)
	}
	for _, req := range f.model.requests()[1:] {
		if out := lastToolResult(t, req); !strings.Contains(out, "\n"+blockedText+"\n") {
			t.Errorf("the agent was told %q", out)
		}
	}
	if events := f.auth.audited(authority.AuditApprovalDecided); len(events) != 2 || events[0].Decision != "blocked" || events[0].Channel != "reviewer" {
		t.Errorf("audit = %+v", events)
	}
	if content := judge.requests()[1].Messages[1].Content; !strings.Contains(content, `"status":"blocked"`) {
		t.Error("the reviewer does not see that the earlier call was blocked")
	}
}

func TestAutoVerdictTextIsMasked(t *testing.T) {
	leak := strings.Replace(verdictArgs("high", "none", "", "block"), "Routine step.", `sends password=hunter2222\u001b[2J`, 1)
	f, _ := autoFixture(t, []step{answer(verdictResponse("tool_calls", leak)), fail(errors.New("key password=hunter2222 refused")), fail(errBoom)},
		callTool("c1", "deploy", `{}`), callTool("c2", "deploy", `{}`), say("ok"))
	f.register(t, deploy("deploy"))
	f.run(t, f.agent(t), "go")
	seen, _ := json.Marshal([]any{f.events, f.auth.audited(authority.AuditApprovalDecided), f.broker.requests(), f.model.requests()})
	if strings.Contains(string(seen), "hunter2222") || strings.Contains(string(seen), `\u001b`) {
		t.Errorf("verdict text got through unmasked: %s", seen)
	}
}

func TestAutoReviewerAsks(t *testing.T) {
	f, judge := autoFixture(t, []step{asks}, callTool("c1", "deploy", `{}`), say("ok"))
	f.broker.decide = approveAll
	tool := deploy("deploy")
	f.register(t, tool)
	f.run(t, f.agent(t), "go")
	f.wantCalls(t, judge, 1, 1)
	if got := f.broker.requests()[0].Advice; got != "Reviewer: Routine step." || tool.runCount() != 1 {
		t.Errorf("advice %q, runs %d", got, tool.runCount())
	}
	if got := f.finished()[0].Review; got != "" {
		t.Errorf("a person's approval is shown as %q", got)
	}
}

func TestAutoPersonRoutes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the shell tool cannot run commands on Windows")
	}
	schedule := &fakeTool{name: "schedule", effects: []sp.Effect{{Setting: sp.SettingScheduledChanges}}}
	restart := &fakeTool{name: "restart", effects: []sp.Effect{{Setting: sp.SettingServiceChanges}}, card: reversibleCard("restart")}
	undoable := &fakeTool{name: "undoable", effects: []sp.Effect{{Setting: sp.SettingPackageChanges}},
		card: &approval.EffectCard{Summary: "x", Reversibility: approval.Recoverable}}
	for name, tc := range map[string]struct {
		call   step
		env    string
		person bool
	}{
		"credential":              {shellStep("cat .env"), "", true},
		"nested harness":          {shellStep("cvkeharness run x"), "", true},
		"cron tool":               {callTool("c1", "schedule", `{}`), "", true},
		"cron command":            {shellStep("crontab jobs.txt"), "", true},
		"service":                 {callTool("c1", "restart", `{}`), "staging", false},
		"service on prod":         {callTool("c1", "restart", `{}`), "PROD", true},
		"service on odd target":   {callTool("c1", "restart", `{}`), "st\u00e4ging", true},
		"change on prod":          {callTool("c1", "deploy", `{}`), "prod-eu", true},
		"shell change on prod":    {shellStep("touch ../outside.txt"), "prod", true},
		"undoable change on prod": {callTool("c1", "undoable", `{}`), "prod", false},
	} {
		f, judge := autoFixture(t, []step{blocks}, tc.call, say("ok"))
		dry := f.dryShell(t)
		f.write(t, "work/.env", "X=1\n")
		for _, tool := range []tools.Tool{schedule, deploy("deploy"), reviewedTool{restart}, reviewedTool{undoable}} {
			f.register(t, tool)
		}
		f.opts.Environment = tc.env
		f.run(t, f.agent(t), "go")
		if got := len(f.broker.requests()) == 1; got != tc.person || (len(judge.requests()) == 1) == tc.person {
			t.Errorf("%s: %d cards, %d reviewer calls", name, len(f.broker.requests()), len(judge.requests()))
		}
		if dry.runs != 0 {
			t.Errorf("%s: ran", name)
		}
	}
	if schedule.runCount()+restart.runCount()+undoable.runCount() != 0 {
		t.Error("an unapproved tool ran")
	}
}

func TestAutoTaintedCardTier(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the shell tool cannot run commands on Windows")
	}
	marked := &approval.EffectCard{Summary: "x", TaintShownOnly: true}
	for name, tc := range map[string]struct {
		profile sp.Profile
		call    step
		env     string
		tier    approval.Tier
	}{
		"install":              {sp.ProfileAuto, shellStep("npm install"), "", approval.Tier1},
		"typed":                {sp.ProfileAuto, callTool("c1", "deploy", `{}`), "", approval.Tier1},
		"credential":           {sp.ProfileAuto, shellStep("cat .env"), "", approval.Tier2},
		"nested harness":       {sp.ProfileAuto, shellStep("cvkeharness run x"), "", approval.Tier2},
		"install on prod":      {sp.ProfileAuto, shellStep("npm install"), "prod", approval.Tier2},
		"other profile":        {sp.ProfileReasonable, callTool("c1", "deploy", `{}`), "", approval.Tier2},
		"other profile, shell": {sp.ProfileReasonable, shellStep("npm install"), "", approval.Tier2},
	} {
		f := newFixture(t, fixtureConfig{profile: tc.profile, sandbox: true}, tc.call, say("ok"))
		judge := &scriptedProvider{steps: []step{asks}}
		f.opts.Reviewer = provider.Model{Provider: judge, ID: "reviewer-test"}
		f.dryShell(t)
		f.write(t, "work/.env", "X=1\n")
		tool := deploy("deploy")
		tool.card = marked
		f.register(t, reviewedTool{tool})
		f.opts.Environment = tc.env
		a := f.agent(t)
		a.recordTaint("web:example.com")
		f.run(t, a, "go")
		cards := f.broker.requests()
		if len(cards) != 1 {
			t.Fatalf("%s: %d cards", name, len(cards))
		}
		card := cards[0].Card
		if got := approval.EffectiveTier(card); got != tc.tier || card.Tier != tc.tier || len(card.Taint) != 1 || card.TaintShownOnly != (tc.tier == approval.Tier1) {
			t.Errorf("%s: Tier %d, card %+v, want Tier %d", name, got, card, tc.tier)
		}
		for _, req := range judge.requests() {
			if strings.Contains(req.Messages[1].Content, "taint_shown_only") {
				t.Errorf("%s: the reviewer is told about the tier rule", name)
			}
		}
	}
}

func TestAutoBreaker(t *testing.T) {
	call := callTool("c1", "deploy", `{}`)
	f, judge := autoFixture(t, []step{blocks, blocks, approves, blocks, blocks, blocks, blocks},
		call, call, call, call, call, call, say("ok"), call, call, call, say("ok"))
	f.register(t, deploy("deploy"))
	outcome := approval.Rejected
	f.broker.decide = func(approval.Request) approval.Outcome { return outcome }
	a := f.agent(t)
	f.run(t, a, "go")
	f.wantCalls(t, judge, 6, 0)
	f.broker.decide = func(approval.Request) approval.Outcome {
		defer func() { outcome = approval.Approved }()
		return outcome
	}
	f.run(t, a, "again")
	f.wantCalls(t, judge, 7, 2)
	if got := f.broker.requests()[0].Reason; !strings.Contains(got, "3 calls in a row") {
		t.Errorf("reason = %q", got)
	}
	wantStatus(t, f, ToolBlocked, ToolBlocked, ToolOK, ToolBlocked, ToolBlocked, ToolBlocked, ToolRejected, ToolOK, ToolBlocked)
}

func TestAutoRejectedCallStaysWithThePerson(t *testing.T) {
	call := callTool("c1", "deploy", `{}`)
	f, judge := autoFixture(t, []step{asks, approves, approves}, call, call, callTool("c2", "deploy", `{"to":"b"}`), call, call, say("ok"))
	tool := deploy("deploy")
	f.register(t, tool)
	f.broker.decide = func(approval.Request) approval.Outcome {
		if len(f.broker.reqs) < 3 {
			return approval.Rejected
		}
		return approval.Approved
	}
	f.run(t, f.agent(t), "go")
	wantStatus(t, f, ToolRejected, ToolRejected, ToolOK, ToolOK, ToolOK)
	f.wantCalls(t, judge, 3, 3)
}

func TestAutoRejectionIgnoresSpellingAndState(t *testing.T) {
	f, judge := autoFixture(t, []step{asks, approves, approves, approves},
		callTool("c1", "deploy", `{"to":"a","n":1}`), callTool("c2", "deploy", `{ "n": 1, "to": "\u0061" }`),
		callTool("c3", "deploy", `{"to":"a","n":1}`), say("ok"))
	target := "demo"
	tool := &fakeTool{name: "deploy", effectsFn: func() []sp.Effect { return []sp.Effect{{Setting: sp.SettingCloudChanges, Target: target}} }}
	f.register(t, tool)
	f.broker.decide = func(approval.Request) approval.Outcome {
		if len(f.broker.reqs) == 2 {
			target = "changed"
		}
		return approval.Rejected
	}
	f.run(t, f.agent(t), "go")
	wantStatus(t, f, ToolRejected, ToolRejected, ToolRejected)
	f.wantCalls(t, judge, 1, 3)
}

func TestAllowBlockedIgnoresSpelling(t *testing.T) {
	f, judge := autoFixture(t, []step{blocks, blocks}, callTool("c1", "deploy", `{"to":"a","n":1}`), say("ok"),
		callTool("c2", "deploy", `{"n": 1, "to": "a"}`), say("ok"))
	f.register(t, deploy("deploy"))
	a := f.agent(t)
	f.run(t, a, "go")
	if !a.AllowBlocked("c1") {
		t.Fatal("not released")
	}
	f.run(t, a, "again")
	f.wantCalls(t, judge, 1, 1)
}

func TestAllowBlocked(t *testing.T) {
	same, other := callTool("c1", "deploy", `{"to":"a"}`), callTool("c2", "deploy", `{"to":"b"}`)
	f, judge := autoFixture(t, []step{blocks, approves, blocks}, same, say("ok"), other, same, same, say("ok"))
	tool := deploy("deploy")
	f.register(t, tool)
	f.broker.decide = approveAll
	a := f.agent(t)
	if a.AllowBlocked("c1") {
		t.Error("released a call that was never blocked")
	}
	f.run(t, a, "go")
	if a.AllowBlocked("c9") || a.AllowBlocked("") || !a.AllowBlocked("c1") {
		t.Error("the wrong call was released")
	}
	f.run(t, a, "again")
	wantStatus(t, f, ToolBlocked, ToolOK, ToolOK, ToolBlocked)
	f.wantCalls(t, judge, 3, 1)
	if cards := f.broker.requests(); len(cards) != 1 || !strings.Contains(cards[0].Card.Command, `"a"`) {
		t.Errorf("cards = %+v", cards)
	}
}

func TestAutoStateKeepsNoPayload(t *testing.T) {
	const payload = "customer-text-4711"
	f, _ := autoFixture(t, []step{blocks, asks, blocks}, callTool("c1", "deploy", `{"to":"`+payload+`"}`), callTool("c2", "deploy", `{"to":"`+payload+`2"}`),
		callTool("c3", "deploy", `{"to":"`+payload+`3"}`), say("ok"))
	f.register(t, deploy("deploy"))
	a := f.agent(t)
	f.run(t, a, "go")
	a.AllowBlocked("c1")
	if s := &a.autoState; len(s.blocked) != 1 || len(s.released) != 1 || len(s.rejected) != 1 {
		t.Fatalf("state %d blocked, %d released, %d rejected", len(s.blocked), len(s.released), len(s.rejected))
	}
	if kept := fmt.Sprintf("%v %v %v", a.autoState.blocked, a.autoState.released, a.autoState.rejected); strings.Contains(kept, payload) || strings.Contains(kept, "deploy") {
		t.Errorf("the agent keeps the payload: %s", kept)
	}
}

func TestAllowBlockedFollowsTheBinding(t *testing.T) {
	f, judge := autoFixture(t, []step{blocks, blocks}, callTool("c1", "deploy", `{}`), say("ok"), callTool("c1", "deploy", `{}`), say("ok"))
	tool := deploy("deploy")
	f.register(t, tool)
	a := f.agent(t)
	f.run(t, a, "go")
	if !a.AllowBlocked("c1") {
		t.Fatal("not released")
	}
	tool.effects = []sp.Effect{{Setting: sp.SettingCloudChanges, Target: "other"}}
	f.run(t, a, "again")
	f.wantCalls(t, judge, 2, 0)
}

func TestReviewerFailureAsks(t *testing.T) {
	prose := answer(provider.Response{Message: provider.Message{Content: "I approve."}, FinishReason: "stop"})
	hang := func(ctx context.Context, _ provider.Request, _ func(provider.Event)) (provider.Response, error) {
		<-ctx.Done()
		return provider.Response{}, ctx.Err()
	}
	for name, bad := range map[string]step{"error": fail(errBoom), "timeout": hang, "prose": prose} {
		f, judge := autoFixture(t, []step{bad, bad}, callTool("c1", "deploy", `{}`), say("ok"))
		f.opts.ReviewerTimeout = 50 * time.Millisecond
		tool := deploy("deploy")
		f.register(t, tool)
		f.run(t, f.agent(t), "go")
		f.wantCalls(t, judge, 2, 1)
		if got := f.broker.requests()[0].Advice; got != "Reviewer gave no verdict" || tool.runCount() != 0 {
			t.Errorf("%s: advice %q, runs %d", name, got, tool.runCount())
		}
		wantStatus(t, f, ToolRejected)
	}
}

func TestReviewerCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	f, judge := autoFixture(t, []step{func(c context.Context, r provider.Request, e func(provider.Event)) (provider.Response, error) {
		cancel()
		return approves(c, r, e)
	}}, callTool("c1", "deploy", `{}`))
	tool := deploy("deploy")
	f.register(t, tool)
	if _, err := f.agent(t).Run(ctx, "go"); !errors.Is(err, context.Canceled) {
		t.Errorf("turn ended with %v", err)
	}
	wantStatus(t, f, ToolCancelled)
	f.wantCalls(t, judge, 1, 0)
	if tool.runCount() != 0 {
		t.Error("ran after a cancel")
	}
}

func TestReviewerBudgetEndsTheTurn(t *testing.T) {
	two := func(context.Context, provider.Request, func(provider.Event)) (provider.Response, error) {
		calls := []provider.ToolCall{{ID: "c1", Name: "deploy", Arguments: json.RawMessage(`{}`)}, {ID: "c2", Name: "deploy", Arguments: json.RawMessage(`{}`)}}
		return withUsage(provider.Response{Message: provider.Message{ToolCalls: calls}, FinishReason: "tool_calls"}, 10, 1), nil
	}
	for name, used := range map[string]int{"over": 5000, "exact": 984} {
		t.Run(name, func(t *testing.T) {
			f, judge := autoFixture(t, []step{answer(withUsage(verdictResponse("tool_calls", verdictArgs("low", "none", "", "approve")), used, 5))}, two)
			f.opts.TokenBudget = 1000
			tool := deploy("deploy")
			f.register(t, tool)
			if _, err := f.agent(t).Run(t.Context(), "go"); !errors.Is(err, ErrTokenBudget) {
				t.Errorf("turn ended with %v", err)
			}
			wantStatus(t, f, ToolSkipped, ToolSkipped)
			f.wantCalls(t, judge, 1, 0)
			if tool.runCount() != 0 || strings.Contains(f.finished()[1].Detail, "crashed") {
				t.Errorf("runs %d, events %+v", tool.runCount(), f.finished())
			}
		})
	}
}

func TestAutoChangedAfterReview(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the shell tool cannot run commands on Windows")
	}
	target := "demo"
	f, _ := autoFixture(t, []step{func(c context.Context, r provider.Request, e func(provider.Event)) (provider.Response, error) {
		target = "other"
		return approves(c, r, e)
	}}, callTool("c1", "deploy", `{}`), say("ok"))
	tool := &fakeTool{name: "deploy", effectsFn: func() []sp.Effect { return []sp.Effect{{Setting: sp.SettingCloudChanges, Target: target}} }}
	f.register(t, tool)
	f.run(t, f.agent(t), "go")
	if minted, _ := f.auth.counts(); minted != 0 || tool.runCount() != 0 || !strings.Contains(f.lastResult(t), "changed after it was reviewed") {
		t.Errorf("minted %d, runs %d, told %q", minted, tool.runCount(), f.lastResult(t))
	}

	f, judge := autoFixture(t, nil, shellStep("sh x.sh > ../out.txt"), say("ok"))
	script := f.write(t, "work/x.sh", "echo one\n")
	edit := func(text string) step {
		return func(c context.Context, r provider.Request, e func(provider.Event)) (provider.Response, error) {
			if err := os.WriteFile(script, []byte(text), 0o600); err != nil {
				t.Error(err)
			}
			return approves(c, r, e)
		}
	}
	judge.steps = []step{edit("echo two\n"), edit("echo three\n")}
	f.run(t, f.agent(t), "go")
	wantStatus(t, f, ToolError)
	if _, err := os.Stat(filepath.Join(f.home, "out.txt")); err == nil {
		t.Error("a script that changed after its review ran")
	}
}

func testRepository(t *testing.T, f *fixture) {
	t.Helper()
	git, err := proc.Resolve("git")
	if err != nil || !git.SystemOwned {
		t.Skipf("system-owned git unavailable: %v", err)
	}
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"}, {"add", "-A"},
		{"-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-q", "--allow-empty", "-m", "x"},
	} {
		cmd := exec.Command(git.RealPath, args...)
		cmd.Dir, cmd.Env = f.work, []string{"PATH=/usr/bin:/bin", "HOME=" + f.home, "GIT_CONFIG_NOSYSTEM=1"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s", args, out)
		}
	}
}

func TestAutoDeleteChangedDuringReview(t *testing.T) {
	f, judge := autoFixture(t, nil, callTool("c1", "shell", `{"command":"rm clean.txt","access":"full"}`), say("ok"))
	dry := f.dryShell(t)
	f.write(t, "work/clean.txt", "clean\n")
	testRepository(t, f)
	edit := func(text string) step {
		return func(c context.Context, r provider.Request, e func(provider.Event)) (provider.Response, error) {
			f.write(t, "work/clean.txt", text)
			return approves(c, r, e)
		}
	}
	judge.steps = []step{edit("new work\n"), edit("clean\n")}
	f.run(t, f.agent(t), "go")
	wantStatus(t, f, ToolError)
	if minted, _ := f.auth.counts(); dry.runs != 0 || minted != 0 {
		t.Errorf("runs %d, minted %d", dry.runs, minted)
	}
}

func TestAutoConfinement(t *testing.T) {
	needsProjectSandbox(t)
	for command, want := range map[string]string{
		"npm install":           "project sandbox with network",
		"rm notes.txt":          "project sandbox",
		"touch ../outside.txt":  "unconfined",
		"echo hi > a.txt":       "project sandbox",
		"curl https://e.org/ x": "project sandbox with network",
	} {
		f, _ := autoFixture(t, []step{approves}, shellStep(command), say("ok"))
		f.dryShell(t)
		testRepository(t, f)
		f.write(t, "work/notes.txt", "x\n")
		f.run(t, f.agent(t), "go")
		if got := f.finished()[0]; got.Confinement != want || got.Status != ToolOK {
			t.Errorf("%q: %+v, want confinement %q", command, got, want)
		}
	}
}

type queueBroker struct {
	scriptedBroker
	begun, finished int
}

func (b *queueBroker) JournaledAction(context.Context, int) (string, []byte, error) {
	return "", nil, nil
}

func (b *queueBroker) BeginApprovedAction(_ context.Context, _ int, _, grant string) error {
	b.begun++
	if grant != "" {
		return errBoom
	}
	return nil
}

func (b *queueBroker) FinishApprovedAction(context.Context, string, []byte) error {
	b.finished++
	return nil
}

func (b *queueBroker) ReplayDiverged() error { return errBoom }

func TestAutoUnattended(t *testing.T) {
	needsProjectSandbox(t)
	for _, tainted := range []bool{false, true} {
		f, judge := autoFixture(t, nil, shellStep("echo hi > a.txt"), shellStep("touch ../outside.txt"), say("ok"))
		queue := &queueBroker{}
		queue.decide = func(approval.Request) approval.Outcome { return approval.Deferred }
		f.opts.Broker, f.opts.Unattended = queue, true
		f.opts.ResumeApproval = func(context.Context, approval.Request) (string, error) { return "", nil }
		a := f.agent(t)
		if tainted {
			a.recordTaint("web:example.com")
		}
		_, err := a.Run(t.Context(), "go")
		want, cards := ToolDeferred, 1
		if tainted {
			want, cards = ToolDenied, 0
		}
		if errors.Is(err, ErrApprovalDeferred) == tainted {
			t.Errorf("tainted %t: turn ended with %v", tainted, err)
		}
		wantStatus(t, f, ToolOK, want)
		if queue.begun != 1 || queue.finished != 1 || len(queue.requests()) != cards || len(judge.requests()) != 0 {
			t.Errorf("tainted %t: journaled %d/%d, queued %d, reviewed %d", tainted, queue.begun, queue.finished, len(queue.requests()), len(judge.requests()))
		}
	}
}

func TestAutoTaintedPush(t *testing.T) {
	git, err := proc.Resolve("git")
	if err != nil {
		t.Skip(err)
	}
	f, judge := autoFixture(t, []step{approves, approves}, callTool("c1", "web_fetch", `{}`), shellStep("git push origin main"), say("ok"))
	for _, args := range [][]string{
		{"init", "-q", "--bare", "../remote.git"}, {"init", "-q", "-b", "main"}, {"remote", "add", "origin", "../remote.git"},
		{"-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-q", "--allow-empty", "-m", "x"},
	} {
		cmd := exec.Command(git.RealPath, args...)
		cmd.Dir, cmd.Env = f.work, []string{"PATH=/usr/bin:/bin", "HOME=" + f.home, "GIT_CONFIG_NOSYSTEM=1"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s", args, out)
		}
	}
	f.register(t, &fakeTool{name: "web_fetch", effects: []sp.Effect{{Setting: sp.SettingNetworkAccess, Target: "example.com"}},
		result: tools.Result{Output: "page", Taint: "web:example.com"}})
	a := f.agent(t)
	f.run(t, a, "go")
	f.wantCalls(t, judge, 2, 0)
	wantStatus(t, f, ToolOK, ToolOK)
	if len(a.Taint()) == 0 || !strings.Contains(judge.requests()[1].Messages[1].Content, untrustedFact) {
		t.Error("the push was not reviewed as part of a tainted session")
	}
	if _, err := os.Stat(filepath.Join(f.home, "remote.git", "refs", "heads", "main")); err != nil {
		t.Errorf("the push did not arrive: %v", err)
	}
}

func TestAutoTypedEditInProject(t *testing.T) {
	edit := func(f *fixture, target string, r approval.Reversibility) reviewedTool {
		return reviewedTool{&fakeTool{name: "edit", effects: []sp.Effect{{Setting: sp.SettingFileOverwrite, Target: filepath.Join(f.work, target)}},
			card: &approval.EffectCard{Summary: "edit", Reversibility: r}}}
	}
	for name, tc := range map[string]struct {
		target             string
		undo               approval.Reversibility
		tainted            bool
		unattended, silent bool
		allow              bool
	}{
		"plain":              {target: "a.go", undo: approval.Recoverable, silent: true},
		"allowed":            {target: "a.go", undo: approval.Recoverable, allow: true, silent: true},
		"allowed outside":    {target: "../a.go", undo: approval.Recoverable, allow: true},
		"tainted":            {target: "a.go", undo: approval.Recoverable, tainted: true, silent: true},
		"tainted unattended": {target: "a.go", undo: approval.Recoverable, tainted: true, unattended: true},
		"cannot be undone":   {target: "a.go"},
		"git":                {target: ".git/hooks/pre-commit", undo: approval.Recoverable},
		"credential":         {target: ".env", undo: approval.Recoverable},
		"outside":            {target: "../a.go", undo: approval.Recoverable},
	} {
		f, judge := autoFixture(t, []step{blocks}, callTool("c1", "edit", `{}`), say("ok"))
		if tc.allow {
			f, judge = autoFixtureWith(t, map[string]string{sp.SettingFileOverwrite: "allow"}, []step{blocks}, callTool("c1", "edit", `{}`), say("ok"))
		}
		f.opts.Unattended = tc.unattended
		tool := edit(f, tc.target, tc.undo)
		f.register(t, tool)
		a := f.agent(t)
		if tc.tainted {
			a.recordTaint("web:example.com")
		}
		f.run(t, a, "go")
		reviews := 1
		if tc.silent || tc.unattended {
			reviews = 0
		}
		if (tool.runCount() == 1) != tc.silent || len(judge.requests()) != reviews || len(f.auth.audited(authority.AuditToolUnapproved)) != tool.runCount() {
			t.Errorf("%s: %d runs, %d reviews, audit %+v", name, tool.runCount(), len(judge.requests()), f.auth.audited(authority.AuditToolUnapproved))
		}
	}
}

func TestAutoRecoveryEdits(t *testing.T) {
	for name, tc := range map[string]struct {
		action string
		plan   func(work string) recovery.Manifest
		silent bool
	}{
		"apply": {"apply", func(work string) recovery.Manifest {
			return recovery.Manifest{Entries: []recovery.Entry{{Action: "replace", Path: filepath.Join(work, "a.go"),
				Before: recovery.Fingerprint{Exists: true}, After: recovery.Fingerprint{Exists: true}}}}
		}, true},
		"apply_snapshot":   {"apply_snapshot", snapshotPlan("restore"), false},
		"recover_snapshot": {"recover_snapshot", snapshotPlan("restore"), false},
		"checkpoint":       {"apply_snapshot", snapshotPlan("checkpoint"), false},
	} {
		for _, setting := range []string{"ask", "allow"} {
			f, judge := autoFixtureWith(t, map[string]string{
				sp.SettingFileCreate: setting, sp.SettingFileOverwrite: setting, sp.SettingFileDelete: setting,
			}, []step{blocks}, callTool("c1", "recovery_manage", `{}`), say("ok"))
			op := recovery.Operation{Plan: tc.plan(f.work)}
			op.ID, op.Digest = strings.Repeat("a", 32), strings.Repeat("b", 64)
			card := tools.RecoveryCard(tc.action, op)
			tool := &fakeTool{name: "recovery_manage", card: &card,
				effects: tools.RecoverySessionEffects(tc.action, op, tools.RecoverySession{Home: f.home, WorkDir: f.work})}
			f.reg = tools.NewRegistry()
			f.opts.Registry = f.reg
			f.register(t, reviewedTool{tool})
			f.run(t, f.agent(t), "go")
			if (tool.runCount() == 1) != tc.silent || (len(judge.requests()) == 0) != tc.silent {
				t.Errorf("%s with %s: %d runs, %d reviews", name, setting, tool.runCount(), len(judge.requests()))
			}
		}
	}
}

func snapshotPlan(action string) func(string) recovery.Manifest {
	return func(work string) recovery.Manifest {
		return recovery.Manifest{Snapshot: &recovery.SnapshotPlan{Action: action, Config: recovery.SnapshotTarget{Name: "data", Path: filepath.Join(work, "data")}}}
	}
}

func TestAutoTypedToolsIgnoreAllowedChanges(t *testing.T) {
	overrides := map[string]string{sp.SettingAllowedChanges: "run", sp.SettingNetworkAccess: "allow", sp.SettingCloudChanges: "allow"}
	for _, unattended := range []bool{false, true} {
		for name, effect := range map[string]sp.Effect{
			"web_search": {Setting: sp.SettingNetworkAccess, Target: "example.com"},
			"deploy":     {Setting: sp.SettingCloudChanges, Target: "demo"},
		} {
			f, judge := autoFixtureWith(t, overrides, []step{blocks}, callTool("c1", name, `{}`), say("ok"))
			f.opts.Unattended = unattended
			f.broker.decide = func(approval.Request) approval.Outcome { return approval.Deferred }
			tool := &fakeTool{name: name, effects: []sp.Effect{effect}}
			f.reg = tools.NewRegistry()
			f.opts.Registry = f.reg
			f.register(t, tool)
			f.run(t, f.agent(t), "go")
			if tool.runCount() != 0 {
				t.Errorf("%s, unattended %t: ran without a decision", name, unattended)
			}
			if unattended {
				f.wantCalls(t, judge, 0, 1)
				wantStatus(t, f, ToolDeferred)
			} else {
				f.wantCalls(t, judge, 1, 0)
				wantStatus(t, f, ToolBlocked)
			}
		}
	}
}

func TestAutoShellIgnoresAllowedChanges(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the shell tool cannot run commands on Windows")
	}
	f := newFixture(t, fixtureConfig{profile: sp.ProfileAuto, sandbox: true, overrides: map[string]string{
		sp.SettingAllowedChanges: "run", sp.SettingUnknownCommands: "allow", sp.SettingFileCreate: "allow", sp.SettingFileOverwrite: "allow",
	}}, shellStep("cvkeharness run x"), shellStep("touch ../outside.txt"), say("ok"))
	judge := &scriptedProvider{steps: []step{blocks}}
	f.opts.Reviewer = provider.Model{Provider: judge, ID: "reviewer-test"}
	dry := f.dryShell(t)
	f.run(t, f.agent(t), "go")
	f.wantCalls(t, judge, 1, 1)
	if dry.runs != 0 {
		t.Error("ran without a decision")
	}
}

func TestAutoPrompt(t *testing.T) {
	for _, profile := range []sp.Profile{sp.ProfileAuto, sp.ProfileReasonable} {
		f := newFixture(t, fixtureConfig{profile: profile}, say("ok"))
		f.opts.Reviewer = provider.Model{Provider: &scriptedProvider{}, ID: "reviewer-test"}
		f.run(t, f.agent(t), "go")
		prompt := f.model.requests()[0].Messages[0].Content
		if got := strings.Contains(prompt, "reviewed automatically"); got != (profile == sp.ProfileAuto) {
			t.Errorf("%s: automatic review in the prompt: %t", profile, got)
		}
		if got := strings.Contains(prompt, "sandbox without network"); got != (profile == sp.ProfileAuto && sandbox.ProjectSupported) {
			t.Errorf("%s: sandbox in the prompt: %t", profile, got)
		}
	}
}

func TestOtherProfilesNeverReview(t *testing.T) {
	for _, profile := range []sp.Profile{sp.ProfileExtraStrict, sp.ProfileReasonable, sp.ProfileLLMAdvisor, sp.ProfileLessStrict, sp.ProfileMinimal} {
		f := newFixture(t, fixtureConfig{profile: profile, sandbox: true}, shellStep("echo hi > a.txt"), callTool("c2", "deploy", `{}`), callTool("c3", "restart", `{}`), say("ok"))
		judge := &scriptedProvider{}
		f.opts.Reviewer = provider.Model{Provider: judge, ID: "reviewer-test"}
		f.dryShell(t)
		f.register(t, deploy("deploy"))
		f.register(t, reviewedTool{&fakeTool{name: "restart", effects: []sp.Effect{{Setting: sp.SettingServiceChanges}}, card: reversibleCard("restart")}})
		a := f.agent(t)
		f.run(t, a, "go")
		if n := len(judge.requests()); n != 0 {
			t.Errorf("%s: %d reviewer calls", profile, n)
		}
		for _, ev := range f.finished() {
			if ev.Review != "" || ev.Status == ToolBlocked || ev.Confinement == "project sandbox" || a.AllowBlocked(ev.CallID) {
				t.Errorf("%s: %+v", profile, ev)
			}
		}
	}
}
