package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/provider"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

// step is one scripted model response. It may inspect the request.
type step func(ctx context.Context, req provider.Request, onEvent func(provider.Event)) (provider.Response, error)

// scriptedProvider replays steps in order and records every request.
type scriptedProvider struct {
	mu    sync.Mutex
	steps []step
	reqs  []provider.Request
}

func (p *scriptedProvider) Name() string { return "scripted" }

func (p *scriptedProvider) Chat(ctx context.Context, req provider.Request, onEvent func(provider.Event)) (provider.Response, error) {
	p.mu.Lock()
	i := len(p.reqs)
	p.reqs = append(p.reqs, req)
	p.mu.Unlock()
	if i >= len(p.steps) {
		return provider.Response{}, fmt.Errorf("scripted provider: no step %d", i)
	}
	return p.steps[i](ctx, req, onEvent)
}

func (p *scriptedProvider) requests() []provider.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]provider.Request(nil), p.reqs...)
}

func callTool(id, name, args string) step {
	return func(context.Context, provider.Request, func(provider.Event)) (provider.Response, error) {
		return provider.Response{
			Message:      provider.Message{Role: provider.RoleAssistant, ToolCalls: []provider.ToolCall{{ID: id, Name: name, Arguments: json.RawMessage(args)}}},
			FinishReason: "tool_calls",
		}, nil
	}
}

func say(text string) step {
	return func(_ context.Context, _ provider.Request, onEvent func(provider.Event)) (provider.Response, error) {
		if onEvent != nil {
			for _, part := range strings.SplitAfter(text, " ") {
				onEvent(provider.Event{Kind: provider.EventText, Text: part})
			}
		}
		return provider.Response{Message: provider.Message{Role: provider.RoleAssistant, Content: text}, FinishReason: "stop"}, nil
	}
}

// lastToolResult returns the content of the last tool message in req.
func lastToolResult(t *testing.T, req provider.Request) string {
	t.Helper()
	for i := len(req.Messages) - 1; i >= 0; i-- {
		if req.Messages[i].Role == provider.RoleTool {
			return req.Messages[i].Content
		}
	}
	t.Fatal("no tool result in request")
	return ""
}

// scriptedBroker answers with decide and records requests.
type scriptedBroker struct {
	mu     sync.Mutex
	decide func(approval.Request) approval.Outcome
	reqs   []approval.Request
}

func (b *scriptedBroker) Decide(ctx context.Context, req approval.Request) (approval.Decision, error) {
	b.mu.Lock()
	b.reqs = append(b.reqs, req)
	b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return approval.Decision{Outcome: approval.Rejected}, err
	}
	out := approval.Rejected
	if b.decide != nil {
		out = b.decide(req)
	}
	return approval.Decision{Outcome: out, Tier: approval.EffectiveTier(req.Card), Channel: "test"}, nil
}

func (b *scriptedBroker) requests() []approval.Request {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]approval.Request(nil), b.reqs...)
}

func approveAll(approval.Request) approval.Outcome { return approval.Approved }

// recordingAuthority wraps the real Authority and records what the loop
// asks of it.
type recordingAuthority struct {
	authority.Authority
	mu       sync.Mutex
	minted   []authority.GrantScope
	grants   []authority.Grant
	ttls     []time.Duration
	consumed []bool
	revoked  []string
	events   []authority.AuditEvent
	// afterMint runs after each successful MintGrant (tests use it to
	// change the host between minting and running).
	afterMint func()
}

func (r *recordingAuthority) MintGrant(ctx context.Context, s authority.GrantScope, ttl time.Duration) (authority.Grant, error) {
	g, err := r.Authority.MintGrant(ctx, s, ttl)
	if err == nil {
		r.mu.Lock()
		r.minted = append(r.minted, s)
		r.grants = append(r.grants, g)
		r.ttls = append(r.ttls, ttl)
		hook := r.afterMint
		r.mu.Unlock()
		if hook != nil {
			hook()
		}
	}
	return g, err
}

func (r *recordingAuthority) RevokeGrant(ctx context.Context, id string) error {
	r.mu.Lock()
	r.revoked = append(r.revoked, id)
	r.mu.Unlock()
	return r.Authority.RevokeGrant(ctx, id)
}

func (r *recordingAuthority) revokedIDs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.revoked...)
}

func (r *recordingAuthority) ConsumeGrant(ctx context.Context, s authority.GrantScope) (bool, error) {
	ok, err := r.Authority.ConsumeGrant(ctx, s)
	r.mu.Lock()
	r.consumed = append(r.consumed, ok)
	r.mu.Unlock()
	return ok, err
}

func (r *recordingAuthority) Audit(ctx context.Context, e authority.AuditEvent) error {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
	return r.Authority.Audit(ctx, e)
}

func (r *recordingAuthority) audited(kind string) []authority.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []authority.AuditEvent
	for _, e := range r.events {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func (r *recordingAuthority) counts() (minted int, consumed []bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.minted), append([]bool(nil), r.consumed...)
}

// fakeRunner records Tier A launches and runs them unconfined: OS
// confinement is not what these tests exercise.
type fakeRunner struct {
	available bool
	mu        sync.Mutex
	specs     []sandbox.Spec
}

func (r *fakeRunner) Status() sandbox.Status {
	if r.available {
		return sandbox.Status{Available: true, Mechanism: "fake"}
	}
	return sandbox.Status{Mechanism: "none", Reason: "test runner"}
}

func (r *fakeRunner) Prepare(ctx context.Context, spec sandbox.Spec) (*sandbox.Prepared, error) {
	if spec.Tier == sandbox.TierA && !r.available {
		return nil, sandbox.ErrUnavailable
	}
	r.mu.Lock()
	r.specs = append(r.specs, spec)
	r.mu.Unlock()
	cmd := exec.CommandContext(ctx, spec.Argv[0], spec.Argv[1:]...)
	cmd.Dir, cmd.Env = spec.Dir, spec.Env
	return &sandbox.Prepared{Cmd: cmd, Cleanup: func() {}}, nil
}

func (r *fakeRunner) launches() []sandbox.Spec {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sandbox.Spec(nil), r.specs...)
}

// fakeTool is a configurable tool for flows the typed tools cannot reach.
type fakeTool struct {
	name    string
	effects []sp.Effect
	// effectsFn, when set, replaces effects (tests that change them).
	effectsFn func() []sp.Effect
	effErr    error
	card      *approval.EffectCard
	result    tools.Result
	run       func(ctx context.Context) (tools.Result, error)
	// notLocalRead withholds the LocalReadOnly declaration a fake whose
	// effects are all commands.read otherwise makes (tests of the
	// verified-read rule).
	notLocalRead bool
	mu           sync.Mutex
	runs         int
}

// LocalReadOnly declares a fake whose effects are all reads a local read
// tool, as file_read and log_inspect are.
func (f *fakeTool) LocalReadOnly() bool {
	effects, err := f.Effects(nil)
	return !f.notLocalRead && err == nil && readOnly(effects)
}

func (f *fakeTool) Name() string            { return f.name }
func (f *fakeTool) Description() string     { return "Test tool " + f.name + "." }
func (f *fakeTool) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }

func (f *fakeTool) Effects(json.RawMessage) ([]sp.Effect, error) {
	if f.effectsFn != nil {
		return f.effectsFn(), f.effErr
	}
	return f.effects, f.effErr
}

func (f *fakeTool) Run(ctx context.Context, _ json.RawMessage) (tools.Result, error) {
	f.mu.Lock()
	f.runs++
	f.mu.Unlock()
	if f.run != nil {
		return f.run(ctx)
	}
	return f.result, nil
}

func (f *fakeTool) runCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runs
}

// reviewedTool is a fakeTool with a Reviewer card.
type reviewedTool struct{ *fakeTool }

func (r reviewedTool) Review(context.Context, json.RawMessage) (approval.EffectCard, error) {
	return *r.card, nil
}

func reversibleCard(name string) *approval.EffectCard {
	return &approval.EffectCard{
		Action: name, Summary: "restart the demo service",
		Changes:       []approval.Change{{Kind: approval.ChangeService, Subject: "demo.service", Action: "restart"}},
		Reversibility: approval.Reversible, Tier: approval.Tier1,
		// A tool cannot assert confinement on behalf of the loop.
		Confined: true,
	}
}

type fixture struct {
	store      *state.Store
	home, work string
	auth       *recordingAuthority
	reg        *tools.Registry
	runner     *fakeRunner
	model      *scriptedProvider
	broker     *scriptedBroker
	events     []Event
	evMu       sync.Mutex
	opts       Options
}

type fixtureConfig struct {
	profile   sp.Profile
	overrides map[string]string
	mode      config.SandboxMode
	sandbox   bool
}

func newFixture(t *testing.T, fc fixtureConfig, steps ...step) *fixture {
	t.Helper()
	home := t.TempDir()
	if real, err := filepath.EvalSymlinks(home); err == nil {
		home = real
	}
	work := filepath.Join(home, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	if fc.profile != "" {
		if err := cfg.Security.ApplyProfile(fc.profile); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range fc.overrides {
		if err := cfg.Security.SetOverride(k, v); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Sandbox = fc.mode
	if cfg.Sandbox == "" {
		cfg.Sandbox = config.SandboxPreferred
	}
	policy, err := cfg.EffectiveSecurity()
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	real, err := authority.New(t.Context(), store, authority.Options{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	auth := &recordingAuthority{Authority: real}
	runner := &fakeRunner{available: fc.sandbox}
	reg, err := tools.NewDefaultRegistry(t.Context(), tools.DefaultsConfig{
		Config: cfg, Authority: auth, Sandbox: runner, Home: home, WorkDir: work, Principal: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		store: store, home: home, work: work, auth: auth, reg: reg, runner: runner,
		model: &scriptedProvider{steps: steps}, broker: &scriptedBroker{},
	}
	set := protected.New(home)
	f.opts = Options{
		Registry: reg, Authority: auth, Broker: f.broker, WorkDir: work, Principal: "operator", Protected: &set,
		Observer: ObserverFunc(func(e Event) {
			f.evMu.Lock()
			f.events = append(f.events, e)
			f.evMu.Unlock()
		}),
	}
	return f
}

func (f *fixture) agent(t *testing.T) *Agent {
	t.Helper()
	opts := f.opts
	opts.Model = provider.Model{Provider: f.model, ID: "primary-test"}
	a, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func (f *fixture) register(t *testing.T, tool tools.Tool) {
	t.Helper()
	if err := f.reg.Register(tool); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) finished() []ToolEvent {
	f.evMu.Lock()
	defer f.evMu.Unlock()
	var out []ToolEvent
	for _, e := range f.events {
		if e.Kind == EventToolFinished {
			out = append(out, *e.Tool)
		}
	}
	return out
}

func (f *fixture) write(t *testing.T, rel, content string) string {
	t.Helper()
	p := filepath.Join(f.home, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// run runs one turn and requires it to succeed.
func (f *fixture) run(t *testing.T, a *Agent, prompt string) TurnResult {
	t.Helper()
	res, err := a.Run(t.Context(), prompt)
	if err != nil {
		t.Fatalf("turn failed: %v", err)
	}
	return res
}

func wantStatus(t *testing.T, f *fixture, want ...ToolStatus) {
	t.Helper()
	got := f.finished()
	if len(got) != len(want) {
		t.Fatalf("finished tool events: got %+v, want statuses %v", got, want)
	}
	for i := range want {
		if got[i].Status != want[i] {
			t.Fatalf("tool event %d: got %+v, want status %s", i, got[i], want[i])
		}
	}
}

var errBoom = errors.New("boom")
