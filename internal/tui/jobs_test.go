package tui_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/tui"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/recovery"
	"github.com/glebenator/cvkeharness/scheduler"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

type fakeJobsBackend struct {
	mu           sync.Mutex
	snap         tui.JobsSnapshot
	setEnabled   []string
	runNowCalls  int
	decideCalls  []approval.Decision
	decideErr    error
	inspectOp    recovery.Operation
	recoverCalls int
}

func (f *fakeJobsBackend) Poll(context.Context) (tui.JobsSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap, nil
}
func (f *fakeJobsBackend) SetEnabled(_ context.Context, id string, on bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setEnabled = append(f.setEnabled, fmt.Sprintf("%s=%v", id, on))
	for i := range f.snap.Jobs {
		if f.snap.Jobs[i].ID == id {
			f.snap.Jobs[i].Enabled = on
			if on {
				f.snap.Jobs[i].State = "scheduled"
			} else {
				f.snap.Jobs[i].State = "paused"
			}
		}
	}
	return nil
}
func (f *fakeJobsBackend) RunNow(_ context.Context, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runNowCalls++
	return "run-manual-01", nil
}
func (f *fakeJobsBackend) DecideApproval(_ context.Context, id string, dec approval.Decision) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decideCalls = append(f.decideCalls, dec)
	if f.decideErr != nil {
		return f.decideErr
	}
	kept := f.snap.Blocked[:0]
	for _, b := range f.snap.Blocked {
		if b.Approval.Request.ID != id {
			kept = append(kept, b)
		}
	}
	f.snap.Blocked = kept
	return nil
}
func (f *fakeJobsBackend) InspectRecovery(_ context.Context, _ string) (recovery.Operation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inspectOp, nil
}
func (f *fakeJobsBackend) RecoverOperation(_ context.Context, op recovery.Operation, _ approval.Decision) (recovery.Operation, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recoverCalls++
	op.Status = recovery.Recovered
	return op, "", nil
}

func newJobsTestShell(clk *fakeClock, b tui.JobsBackend, w, h int) (*tui.Shell, *tui.JobsView) {
	th := plainTheme()
	jv := tui.NewJobsView(tui.JobsOptions{Backend: b, Theme: th, Now: clk.Now, PollInterval: -1, Target: defaultStatus().Target})
	s := tui.New(tui.Options{
		Status:          defaultStatus(),
		Views:           map[tui.ViewID]tui.View{tui.ViewJobs: jv},
		ApprovalSources: []tui.ApprovalSource{jv},
		Theme:           &th,
		Now:             clk.Now,
		InputGuard:      0,
		Width:           w,
		Height:          h,
	})
	driveCmd(s, s.Init())
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
	return s, jv
}

func TestJobsEmptyStatesAndDaemonNotRunning(t *testing.T) {
	clk := newFakeClock()
	b := &fakeJobsBackend{snap: tui.JobsSnapshot{DaemonRunning: false, RecoveryConfigured: false}}
	s, _ := newJobsTestShell(clk, b, 100, 30)
	frame := s.View()
	for _, want := range []string{
		"scheduler daemon is not running",
		"cvkeharness daemon run",
		"No scheduled jobs",
		"cvkeharness jobs add",
		"No blocked approvals",
		"Recovery is not configured",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("empty Jobs view missing %q:\n%s", want, frame)
		}
	}
}

// n10: at 80 columns the Jobs view wraps its help text instead of clipping.
func TestJobsHelpTextWrapsAt80Columns(t *testing.T) {
	clk := newFakeClock()
	b := &fakeJobsBackend{snap: tui.JobsSnapshot{DaemonRunning: false, RecoveryConfigured: false}}
	s, _ := newJobsTestShell(clk, b, 80, 30)
	frame := s.View()
	if strings.Contains(frame, "…") {
		t.Fatalf("Jobs view clipped text at 80 columns:\n%s", frame)
	}
	joined := strings.Join(strings.Fields(frame), " ")
	for _, want := range []string{
		"When an unattended job needs confirmation, it appears here.",
		"Add a recovery: section with authorized roots in config.yaml to enable it.",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("help text %q not shown in full:\n%s", want, frame)
		}
	}
}

func TestJobsPauseResumeAndRunNowConfirmation(t *testing.T) {
	clk := newFakeClock()
	next := clk.Now().Add(15 * time.Minute)
	pin := "abcdef0123456789"
	toolsPin := "shell,file_read"
	probe := &scheduler.ProbeSpec{Argv: []string{"/usr/bin/systemctl", "is-active", "--quiet", "nginx"}, Timeout: 5 * time.Second}
	exit0 := 0
	b := &fakeJobsBackend{snap: tui.JobsSnapshot{
		DaemonRunning:     true,
		ActiveLeases:      1,
		CurrentPolicyHash: pin,
		Jobs: []tui.JobItem{{
			Job: scheduler.Job{
				ID: "job-1", Definitions: scheduler.Definitions{Name: "nightly-disk-check", Schedule: "every 15m", Prompt: "Check /var/log disk usage"},
				Enabled: true, State: "scheduled", NextRunAt: &next,
				PinnedPolicyHash: &pin, ToolAllowlist: &toolsPin, Probe: probe, PinStatus: scheduler.PinsCurrent,
				LastProbe: &scheduler.ProbeResult{Health: scheduler.ProbeHealthy, At: clk.Now().Add(-time.Minute), ExitCode: &exit0},
				Breaker:   &scheduler.BreakerState{Limits: scheduler.BreakerLimits{RunsPerHour: 3, TokensPerHour: 50000}, LLMRuns: 1, Tokens: 1200},
			},
		}},
	}}
	s, _ := newJobsTestShell(clk, b, 100, 30)
	frame := s.View()
	for _, want := range []string{"nightly-disk-check", "Every 15m", "in 15m", "abcdef012345 (current)", "Pins: current", "shell,file_read",
		"/usr/bin/systemctl is-active --quiet nginx · expect exit 0 · timeout 5s", "probe healthy (exit 0) · 1m ago", "1/3 runs · 1200/50000 tokens"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("Jobs view missing %q:\n%s", want, frame)
		}
	}

	// Pause with 'p'.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if len(b.setEnabled) != 1 || b.setEnabled[0] != "job-1=false" {
		t.Fatalf("setEnabled = %v, want [job-1=false]", b.setEnabled)
	}
	// Resume with 'p'.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if len(b.setEnabled) != 2 || b.setEnabled[1] != "job-1=true" {
		t.Fatalf("setEnabled = %v, want [job-1=false job-1=true]", b.setEnabled)
	}

	// Run now opens confirm modal; cancel does not run.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	if !s.HasModal() || !strings.Contains(s.View(), "Run job now?") || !strings.Contains(s.View(), "nightly-disk-check") {
		t.Fatalf("expected Run Now confirm modal:\n%s", s.View())
	}
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if s.HasModal() || b.runNowCalls != 0 {
		t.Fatalf("cancelled run-now should not call RunNow (calls=%d)", b.runNowCalls)
	}

	// Confirming calls RunNow once.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	_ = s.View()
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if s.HasModal() || b.runNowCalls != 1 {
		t.Fatalf("confirmed run-now calls = %d, want 1", b.runNowCalls)
	}
}

func TestJobsBlockedWorkTier2BadgeAndExpiredPolicyGuards(t *testing.T) {
	clk := newFakeClock()
	req := sampleTier2Req(clk.Now())
	salient := approval.SalientTarget(req.Card)
	b := &fakeJobsBackend{snap: tui.JobsSnapshot{
		DaemonRunning: true,
		Blocked: []tui.BlockedItem{{
			Approval:  scheduler.Approval{JobID: "job-prod", RunID: "run-1", Request: req},
			JobName:   "prod-db-upgrade",
			CreatedAt: clk.Now().Add(-3 * time.Minute),
		}},
	}}
	s, _ := newJobsTestShell(clk, b, 100, 30)

	// Approvals badge shows 1 from the scheduler ApprovalSource.
	if badge := s.Approvals().Badge(); badge != "1" {
		t.Fatalf("Approvals badge = %q, want 1", badge)
	}
	if !strings.Contains(s.View(), "2 Approvals (1)") || !strings.Contains(s.View(), "prod-db-upgrade") {
		t.Fatalf("expected badge and blocked item:\n%s", s.View())
	}

	// Switch to Blocked work section and open Effect Card.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRight})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	if !s.HasModal() {
		t.Fatal("expected Effect Card modal")
	}
	_ = s.View() // render first for input guard
	clk.Advance(tui.DefaultInputGuard)

	// Tier 2 refuses bare 'a' and wrong target.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	if !s.HasModal() || len(b.decideCalls) != 0 {
		t.Fatalf("Tier 2 approved without exact salient target (calls=%d)", len(b.decideCalls))
	}

	// Clear and type exact salient target + Enter -> DecideApproval called once, entry disappears.
	sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
	sendRunes(s, salient)
	reviewWholeCard(t, s)
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	if s.HasModal() {
		t.Fatalf("modal should close after Tier 2 confirmation:\n%s", s.View())
	}
	if len(b.decideCalls) != 1 || b.decideCalls[0].Outcome != approval.Approved || b.decideCalls[0].Tier != approval.Tier2 {
		t.Fatalf("decideCalls = %+v, want 1 Tier2 Approved", b.decideCalls)
	}
	if badge := s.Approvals().Badge(); badge != "" {
		t.Fatalf("Approvals badge after approval = %q, want empty", badge)
	}

	// Expired & policy-changed entries cannot be approved.
	t.Run("expired_and_policy_changed_blocked", func(t *testing.T) {
		expReq := sampleTier1Req(clk.Now())
		expReq.ExpiresAt = clk.Now().Add(-1 * time.Minute)
		polReq := sampleTier1Req(clk.Now())
		polReq.ID = "req-policy-changed"
		b2 := &fakeJobsBackend{snap: tui.JobsSnapshot{
			Blocked: []tui.BlockedItem{
				{Approval: scheduler.Approval{JobID: "j1", Request: expReq}, JobName: "expired-job", CreatedAt: clk.Now().Add(-16 * time.Minute)},
				{Approval: scheduler.Approval{JobID: "j2", Request: polReq}, JobName: "drifted-job", CreatedAt: clk.Now().Add(-2 * time.Minute), PolicyChanged: true},
			},
		}}
		s2, _ := newJobsTestShell(clk, b2, 100, 30)
		frame := s2.View()
		if !strings.Contains(frame, "[EXPIRED]") || !strings.Contains(frame, "[POLICY CHANGED]") {
			t.Fatalf("expected EXPIRED and POLICY CHANGED badges:\n%s", frame)
		}
		// Open expired item and press 'a' -> must NOT approve.
		sendKey(s2, tea.KeyMsg{Type: tea.KeyRight})
		sendKey(s2, tea.KeyMsg{Type: tea.KeyEnter})
		_ = s2.View()
		clk.Advance(tui.DefaultInputGuard)
		sendKey(s2, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
		for _, d := range b2.decideCalls {
			if d.Outcome == approval.Approved {
				t.Fatalf("expired approval must never call Decide with Approved: %+v", d)
			}
		}
		// Open policy-changed item and press 'a' -> stays open and never approves.
		sendKey(s2, tea.KeyMsg{Type: tea.KeyEnter})
		_ = s2.View()
		clk.Advance(tui.DefaultInputGuard)
		if !strings.Contains(s2.View(), "CANNOT APPROVE") {
			t.Fatalf("expected CANNOT APPROVE banner for policy-changed entry:\n%s", s2.View())
		}
		sendKey(s2, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
		if !s2.HasModal() {
			t.Fatal("policy-changed modal should ignore 'a'")
		}
		for _, d := range b2.decideCalls {
			if d.Outcome == approval.Approved {
				t.Fatalf("policy-changed approval must never approve: %+v", d)
			}
		}
	})
}

func TestJobsStoreBackendSchedulerApprovalEndToEnd(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	db, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sched, err := scheduler.New(ctx, db, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := sp.Resolve(sp.DefaultSelection())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := authority.New(ctx, db, authority.Options{Policy: pol, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	job, err := sched.CreatePinnedProbe(ctx, scheduler.Definitions{Name: "rotate-logs", Schedule: "every 10m", Prompt: "rotate nginx logs"}, nil, nil, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sched.RunNow(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	// Run a single worker tick with a scripted model that triggers a Tier 1 deferred approval.
	runCtx, cancel := context.WithCancel(ctx)
	var runErr error
	go func() {
		runErr = sched.Serve(runCtx, func(rctx context.Context, claim scheduler.Claim) (scheduler.Result, error) {
			qb, bound := sched.NewBroker(claim, auth)
			reg := tools.NewRegistry()
			_ = reg.Register(stubWriteTool{})
			a, err := agent.New(agent.Options{
				Model: provider.Model{Provider: &oneToolModel{}, ID: "scripted"}, Registry: reg,
				Broker: qb, Authority: bound, ResumeApproval: qb.Resume, Unattended: true, Now: clk.Now,
			})
			if err != nil {
				return scheduler.Result{}, err
			}
			defer a.Close()
			_, err = a.Run(rctx, claim.Job.Prompt)
			cancel()
			return scheduler.Result{}, err
		}, scheduler.WorkerOptions{Slots: 1, Poll: 10 * time.Millisecond})
	}()
	<-runCtx.Done()
	_ = runErr
	// Wait for the worker to persist waiting_approval (the test deadline
	// bounds a worker that never does).
	for {
		if pend, _ := sched.Pending(ctx); len(pend) == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// A card reviewed under another policy is flagged before Decide would
	// refuse it.
	strictPol, err := sp.Resolve(&sp.Selection{Version: sp.SchemaVersion, Profile: sp.ProfileExtraStrict})
	if err != nil {
		t.Fatal(err)
	}
	drift, err := tui.NewStoreJobsBackend(tui.StoreJobsOptions{DB: db, Scheduler: sched, LoadPolicyAuth: func(context.Context) (authority.Authority, sp.EffectivePolicy, error) {
		return auth, strictPol, nil
	}}).Poll(ctx)
	if err != nil || len(drift.Blocked) != 1 || !drift.Blocked[0].PolicyChanged {
		t.Fatalf("approval policy drift not flagged: %+v, %v", drift.Blocked, err)
	}

	backend := tui.NewStoreJobsBackend(tui.StoreJobsOptions{DB: db, Scheduler: sched, LoadPolicyAuth: func(context.Context) (authority.Authority, sp.EffectivePolicy, error) {
		return auth, pol, nil
	}})
	if snap, err := backend.Poll(ctx); err != nil || len(snap.Blocked) != 1 || snap.Blocked[0].PolicyChanged {
		t.Fatalf("current-policy card flagged as drifted: %+v, %v", snap.Blocked, err)
	}
	s, _ := newJobsTestShell(clk, backend, 100, 30)
	if s.Approvals().Badge() != "1" {
		t.Fatalf("expected 1 real scheduled pending approval, got badge %q", s.Approvals().Badge())
	}
	// Approve via Jobs -> Blocked work -> Effect Card modal.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRight})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	_ = s.View()
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	if s.Approvals().Badge() != "" {
		t.Fatalf("expected pending approval cleared after real scheduler Decide, badge=%q", s.Approvals().Badge())
	}
	runs, err := sched.Runs(ctx, job.ID, 5)
	if err != nil || len(runs) == 0 || runs[0].Status != scheduler.Queued {
		t.Fatalf("expected run re-queued after approval, got %+v (err=%v)", runs, err)
	}
}

type stubWriteTool struct{}

func (stubWriteTool) Name() string            { return "write_cfg" }
func (stubWriteTool) Description() string     { return "write test file" }
func (stubWriteTool) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (stubWriteTool) Effects(json.RawMessage) ([]sp.Effect, error) {
	return []sp.Effect{{Setting: sp.SettingFileOverwrite, Target: "/etc/app.conf"}}, nil
}
func (stubWriteTool) Review(context.Context, json.RawMessage) (approval.EffectCard, error) {
	return approval.EffectCard{Action: "write_cfg", Summary: "Update /etc/app.conf", Reversibility: approval.Reversible, Tier: approval.Tier1}, nil
}
func (stubWriteTool) Run(context.Context, json.RawMessage) (tools.Result, error) {
	return tools.Result{Output: "ok"}, nil
}

type oneToolModel struct{ sent bool }

func (*oneToolModel) Name() string { return "scripted" }
func (m *oneToolModel) Chat(context.Context, provider.Request, func(provider.Event)) (provider.Response, error) {
	if !m.sent {
		m.sent = true
		return provider.Response{Message: provider.Message{Role: provider.RoleAssistant, ToolCalls: []provider.ToolCall{{ID: "c1", Name: "write_cfg", Arguments: json.RawMessage(`{}`)}}}, FinishReason: "tool_calls"}, nil
	}
	return provider.Response{Message: provider.Message{Role: provider.RoleAssistant, Content: "done"}, FinishReason: "stop"}, nil
}

func TestJobsRecoveryInspectAndApprovalGatedRecover(t *testing.T) {
	clk := newFakeClock()
	op := recovery.Operation{
		OperationRecord: recovery.OperationRecord{
			ID: "op-abc123456789", Status: recovery.Committed, Digest: "deadbeef0123456789", UpdatedAt: clk.Now().Add(-5 * time.Minute),
		},
		Plan: recovery.Manifest{
			Entries: []recovery.Entry{{
				Action: "replace", Path: "/etc/nginx/conf.d/app.conf",
				Before: recovery.Fingerprint{Exists: true, SHA256: "1111222233334444", Bytes: 512},
				After:  recovery.Fingerprint{Exists: true, SHA256: "aaaa555566667777", Bytes: 640},
			}},
		},
	}
	b := &fakeJobsBackend{
		snap: tui.JobsSnapshot{
			DaemonRunning:      true,
			RecoveryConfigured: true,
			Recovery:           []tui.RecoveryItem{{Record: op.OperationRecord, PathCount: 1}},
		},
		inspectOp: op,
	}
	s, _ := newJobsTestShell(clk, b, 100, 30)
	// Switch to Recovery section (2 rights).
	sendKey(s, tea.KeyMsg{Type: tea.KeyRight})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRight})

	// 'i' opens read-only inspection modal with digests & sizes.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	if !s.HasModal() {
		t.Fatal("expected recovery inspect modal")
	}
	inspectFrame := s.View()
	for _, want := range []string{"/etc/nginx/conf.d/app.conf", "111122223333", "512 B", "aaaa55556666", "640 B"} {
		if !strings.Contains(inspectFrame, want) {
			t.Fatalf("inspect modal missing %q:\n%s", want, inspectFrame)
		}
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyEsc})
	if s.HasModal() {
		t.Fatal("inspect modal should close on Esc")
	}

	// 'R' MUST open Effect Card modal and NEVER run recover directly.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
	if !s.HasModal() || b.recoverCalls != 0 {
		t.Fatalf("R must open approval modal without running recover (hasModal=%v calls=%d)", s.HasModal(), b.recoverCalls)
	}
	modalFrame := s.View()
	if !strings.Contains(modalFrame, "APPROVAL REQUIRED") && !strings.Contains(modalFrame, "HIGH-RISK") {
		t.Fatalf("expected Effect Card modal on R:\n%s", modalFrame)
	}
	// Rejecting does not execute recover.
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if b.recoverCalls != 0 {
		t.Fatalf("rejected recovery should not run (calls=%d)", b.recoverCalls)
	}
	// Re-open and approve -> executes recover once.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
	_ = s.View()
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	if b.recoverCalls != 1 {
		t.Fatalf("approved recovery calls = %d, want 1", b.recoverCalls)
	}
}

func TestJobsGoldenSnapshots(t *testing.T) {
	clk := newFakeClock()
	next := clk.Now().Add(15 * time.Minute)
	pin := "f4e3d2c1b0a987654321"
	toolsPin := "file_read,service_inspect"
	exit3 := 3
	probe := &scheduler.ProbeSpec{Argv: []string{"/usr/bin/systemctl", "is-active", "nginx"}, Timeout: 5 * time.Second, StdoutPattern: "^active$"}
	snap := tui.JobsSnapshot{
		DaemonRunning:      false,
		CurrentPolicyHash:  pin,
		RecoveryConfigured: true,
		Jobs: []tui.JobItem{{
			Job: scheduler.Job{
				ID: "job-001", Definitions: scheduler.Definitions{Name: "check-nginx-health", Schedule: "every 15m", Prompt: "Verify nginx workers and TLS expiry"},
				Enabled: true, State: string(scheduler.WaitingApproval), NextRunAt: &next,
				PinnedPolicyHash: &pin, ToolAllowlist: &toolsPin, Probe: probe, PinStatus: scheduler.PinsCurrent,
				LastProbe: &scheduler.ProbeResult{Health: scheduler.ProbeExitMismatch, At: clk.Now().Add(-2 * time.Minute), ExitCode: &exit3},
				Breaker:   &scheduler.BreakerState{Limits: scheduler.BreakerLimits{RunsPerHour: 3, TokensPerHour: 50000}, LLMRuns: 1, Tokens: 4200},
				LastRun:   &scheduler.Run{ID: "run-01", Status: scheduler.WaitingApproval, Summary: "Operator approval required."},
			},
		}},
		Blocked: []tui.BlockedItem{{
			Approval:  scheduler.Approval{JobID: "job-001", RunID: "run-01", Request: sampleTier1Req(clk.Now())},
			JobName:   "check-nginx-health",
			CreatedAt: clk.Now().Add(-4 * time.Minute),
		}},
		Recovery: []tui.RecoveryItem{{
			Record: recovery.OperationRecord{ID: "op-998877665544", Status: recovery.Committed, UpdatedAt: clk.Now().Add(-12 * time.Minute)}, PathCount: 2,
		}},
	}
	for _, sz := range [][2]int{{100, 30}, {80, 24}} {
		w, h := sz[0], sz[1]
		s, _ := newJobsTestShell(clk, &fakeJobsBackend{snap: snap}, w, h)
		frame := s.View()
		assertFrameBounds(t, frame, w, h)
		assertGolden(t, fmt.Sprintf("jobs_view_%dx%d", w, h), frame)
	}
}

func TestHostileStringsInJobsAndRecoveryNeverLeak(t *testing.T) {
	const rawSecret = "cvke-jobs-hostile-secret-4433221100"
	secrets.RegisterLiteral(rawSecret)
	hostile := func(lbl string) string {
		return lbl + "\x1b[31mRED\x1b[0m\x1b]8;;https://evil.invalid\x07LINK\x1b]8;;\x07\u202Ebidi\u2066\U000E0041 " + rawSecret + " " + strings.Repeat("Z", 5000)
	}
	clk := newFakeClock()
	pin, toolsPin, probeSpec := hostile("pin"), hostile("tools"), hostile("probe")
	probe := &scheduler.ProbeSpec{Argv: []string{"/bin/" + hostile("argv0"), hostile("arg")}, StdoutPattern: hostile("pattern"), Timeout: time.Second}
	req := sampleTier1Req(clk.Now())
	req.Card.Summary = hostile("card-sum")
	op := recovery.Operation{
		OperationRecord: recovery.OperationRecord{ID: hostile("opid"), Status: hostile("st"), Digest: hostile("dig"), Problem: hostile("prob"), UpdatedAt: clk.Now()},
		Plan:            recovery.Manifest{Entries: []recovery.Entry{{Action: "replace", Path: hostile("/etc/app"), Before: recovery.Fingerprint{Exists: true, SHA256: "abc", Bytes: 10}}}},
	}
	b := &fakeJobsBackend{
		snap: tui.JobsSnapshot{
			RecoveryConfigured: true,
			Jobs: []tui.JobItem{{
				Job: scheduler.Job{
					ID: "j1", Definitions: scheduler.Definitions{Name: hostile("job"), Schedule: "every 5m", Prompt: hostile("prompt")},
					Enabled: true, State: "scheduled", PinnedPolicyHash: &pin, ToolAllowlist: &toolsPin, ProbeSpec: &probeSpec, Probe: probe,
					PinStatus: scheduler.PinStatus(hostile("pins")),
					LastProbe: &scheduler.ProbeResult{Health: scheduler.ProbeHealth(hostile("health")), At: clk.Now()},
					LastRun:   &scheduler.Run{Status: scheduler.Failed, Summary: hostile("runsum")},
				},
			}},
			Blocked:  []tui.BlockedItem{{Approval: scheduler.Approval{JobID: "j1", Request: req}, JobName: hostile("bjob"), CreatedAt: clk.Now()}},
			Recovery: []tui.RecoveryItem{{Record: op.OperationRecord, PathCount: 1}},
		},
		inspectOp: op,
	}
	s, _ := newJobsTestShell(clk, b, 100, 30)
	check := func(label, frame string) {
		t.Helper()
		assertFrameBounds(t, frame, 100, 30)
		for _, bad := range []string{"\x1b", "evil.invalid", rawSecret, "\u202E", "\u2066", "\U000E0041"} {
			if strings.Contains(frame, bad) {
				t.Errorf("%s leaked forbidden substring %q", label, bad)
			}
		}
		if strings.Contains(ansi.Strip(frame), strings.Repeat("Z", 200)) {
			t.Errorf("%s failed to bound 5000-char string", label)
		}
	}
	check("jobs_main", s.View())
	// Also inspect recovery modal.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRight})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRight})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	check("recovery_inspect", s.View())
}

var _ = errors.New

// TestJobsStoreBackendReportsIdleDaemonPinsProbeAndDrift reads a real store:
// an idle daemon is running, pins are verified against the current policy,
// the probe breaker is filled in, and a policy change shows as a repin.
func TestJobsStoreBackendReportsIdleDaemonPinsProbeAndDrift(t *testing.T) {
	ctx := t.Context()
	db, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sched, err := scheduler.New(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(p sp.Profile) (authority.Authority, sp.EffectivePolicy) {
		pol, err := sp.Resolve(&sp.Selection{Version: sp.SchemaVersion, Profile: p})
		if err != nil {
			t.Fatal(err)
		}
		auth, err := authority.New(ctx, db, authority.Options{Policy: pol})
		if err != nil {
			t.Fatal(err)
		}
		return auth, pol
	}
	auth, pol := resolve(sp.ProfileReasonable)
	probe := &scheduler.ProbeSpec{Argv: []string{"/usr/bin/true"}, Timeout: time.Second}
	if _, err := sched.CreatePinnedProbe(ctx, scheduler.Definitions{Name: "probe-job", Schedule: "every 1h", Prompt: "check"}, []string{"file_read"}, probe, auth); err != nil {
		t.Fatal(err)
	}
	limits := scheduler.BreakerLimits{RunsPerHour: 3, TokensPerHour: 50000}
	backend := func(a authority.Authority, p sp.EffectivePolicy) *tui.StoreJobsBackend {
		return tui.NewStoreJobsBackend(tui.StoreJobsOptions{DB: db, Scheduler: sched, BreakerLimits: limits,
			LoadPolicyAuth: func(context.Context) (authority.Authority, sp.EffectivePolicy, error) { return a, p, nil }})
	}

	snap, err := backend(auth, pol).Poll(ctx)
	if err != nil || snap.DaemonRunning {
		t.Fatalf("no daemon yet: %+v, %v", snap, err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	served := make(chan error, 1)
	go func() {
		served <- sched.Serve(runCtx, func(context.Context, scheduler.Claim) (scheduler.Result, error) {
			return scheduler.Result{}, errors.New("nothing is due")
		}, scheduler.WorkerOptions{Lease: time.Hour})
	}()
	for !snap.DaemonRunning {
		if snap, err = backend(auth, pol).Poll(ctx); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	if snap.ActiveLeases != 0 || len(snap.Jobs) != 1 {
		t.Fatalf("idle daemon snapshot: %+v", snap)
	}
	j := snap.Jobs[0]
	if j.PinStatus != scheduler.PinsCurrent || j.Probe == nil || j.Breaker == nil || j.Breaker.Limits != limits {
		t.Fatalf("job decoration: pins=%q probe=%+v breaker=%+v", j.PinStatus, j.Probe, j.Breaker)
	}

	strict, strictPol := resolve(sp.ProfileExtraStrict)
	drift, err := backend(strict, strictPol).Poll(ctx)
	if err != nil || drift.Jobs[0].PinStatus != scheduler.PinsPolicyChanged {
		t.Fatalf("policy drift not reported: %+v, %v", drift.Jobs, err)
	}
	clk := newFakeClock()
	s, _ := newJobsTestShell(clk, backend(strict, strictPol), 100, 30)
	frame := s.View()
	for _, want := range []string{"Scheduler daemon active", "[needs repin]", "Pins: needs repin (policy hash mismatch)", "/usr/bin/true · expect exit 0", "0/3 runs"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("Jobs view missing %q:\n%s", want, frame)
		}
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

type recoveryAuditFile struct {
	authority.Authority
	path string
	fail bool
}

func (a recoveryAuditFile) Audit(_ context.Context, ev authority.AuditEvent) error {
	if a.fail {
		return errors.New("injected audit sink failure")
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	return errors.Join(json.NewEncoder(f).Encode(ev), f.Close())
}

func TestRecoverAuditRecordsTierAndChannel(t *testing.T) {
	if !recovery.Supported() {
		t.Skip("recovery executor is unsupported on this platform")
	}
	for _, mode := range []string{"recorded", "sink failure", "authority unavailable"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			db, err := state.Open(filepath.Join(dir, "state", "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			pol, err := sp.Resolve(sp.DefaultSelection())
			if err != nil {
				t.Fatal(err)
			}
			eng, err := recovery.New(ctx, db, recovery.Options{Roots: []string{dir}, Policy: pol.Hash})
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, "target")
			op, err := eng.Prepare(ctx, recovery.Request{Changes: []recovery.Change{{Action: "create", Path: file, Content: "new"}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = eng.Apply(ctx, op.ID, op.Digest); err != nil {
				t.Fatal(err)
			}
			audit := recoveryAuditFile{path: filepath.Join(dir, "recorded.jsonl"), fail: mode == "sink failure"}
			backend := tui.NewStoreJobsBackend(tui.StoreJobsOptions{DB: db, Recovery: eng, RecoveryConfigured: true,
				LoadPolicyAuth: func(context.Context) (authority.Authority, sp.EffectivePolicy, error) {
					if mode == "authority unavailable" {
						return nil, pol, errors.New("injected authority load failure")
					}
					return audit, pol, nil
				}})
			clk := newFakeClock()
			s, _ := newJobsTestShell(clk, backend, 120, 35)
			sendKey(s, tea.KeyMsg{Type: tea.KeyRight})
			sendKey(s, tea.KeyMsg{Type: tea.KeyRight})
			sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
			_ = s.View()
			clk.Advance(tui.DefaultInputGuard)
			sendRunes(s, tools.OperationLabel(op.Digest))
			reviewWholeCard(t, s)
			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
			got, err := eng.Inspect(ctx, op.ID)
			_, statErr := os.Stat(file)
			if err != nil || got.Status != recovery.Recovered || !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("status=%s err=%v statErr=%v", got.Status, err, statErr)
			}
			if mode != "recorded" {
				frame := s.View()
				if !strings.Contains(frame, "audit event not recorded") || !strings.Contains(frame, "recovered") {
					t.Fatalf("missing warning or outcome:\n%s", frame)
				}
				return
			}
			f, err := os.Open(audit.path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			r := json.NewDecoder(f)
			var decided, outcome authority.AuditEvent
			if err = errors.Join(r.Decode(&decided), r.Decode(&outcome)); err != nil {
				t.Fatal(err)
			}
			if decided.Kind != authority.AuditApprovalDecided || decided.Tier != approval.Tier2.String() || decided.Channel != "tui" || decided.Target != op.Digest || decided.Decision != string(approval.Approved) {
				t.Fatalf("approval event: %+v", decided)
			}
			if outcome.Kind != authority.AuditRecoveryOutcome || outcome.Decision != recovery.Recovered || outcome.Target != op.ID {
				t.Fatalf("outcome event: %+v", outcome)
			}
		})
	}
}

// TestJobsPollsAfterOnboardingAttachesBackend is Q5 through the shell: a
// Jobs view created without a backend starts polling once onboarding
// attaches one and the session is rebuilt.
func TestJobsPollsAfterOnboardingAttachesBackend(t *testing.T) {
	th := plainTheme()
	jv := tui.NewJobsView(tui.JobsOptions{Theme: th, PollInterval: -1})
	b := &fakeJobsBackend{snap: tui.JobsSnapshot{DaemonRunning: true, ActiveLeases: 3}}
	s := tui.New(tui.Options{
		Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewJobs: jv}, Theme: &th, Width: 100, Height: 30,
		OnConfigReady: func(*config.Config) (tui.TurnRunner, tui.StatusInfo, []string, error) {
			jv.SetBackend(b, defaultStatus().Target)
			return nil, defaultStatus(), nil, nil
		},
	})
	driveCmd(s, s.Init())
	_, cmd := s.Update(tui.OnboardingCompletedMsg{Config: &config.Config{}})
	driveCmd(s, cmd)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
	if frame := s.View(); !strings.Contains(frame, "3 lease(s)") {
		t.Fatalf("Jobs view never polled the attached backend:\n%s", frame)
	}
}
