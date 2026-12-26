// Tests tab navigation, modals, tool folding, follow mode, cancellation, and end-to-end turns.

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
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/tui"
	"github.com/glebenator/cvkeharness/provider"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

func TestTabSwitchingAndInputCapture(t *testing.T) {
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 80, Height: 24})

	if s.ActiveView() != tui.ViewChat {
		t.Fatalf("initial view = %s, want chat", s.ActiveView())
	}
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	if s.ActiveView() != tui.ViewApprovals {
		t.Fatalf("after '2': view = %s, want approvals", s.ActiveView())
	}
	if !strings.Contains(s.View(), "No approvals pending") {
		t.Fatalf("expected empty approvals text on Approvals tab:\n%s", s.View())
	}
	s.Update(tea.KeyMsg{Type: tea.KeyTab})
	if s.ActiveView() != tui.ViewJobs {
		t.Fatalf("after Tab: view = %s, want jobs", s.ActiveView())
	}
	if !strings.Contains(s.View(), "Jobs, Runs & Recovery") {
		t.Fatalf("expected placeholder text on Jobs tab:\n%s", s.View())
	}
	s.Update(tea.KeyMsg{Type: tea.KeyTab})
	if s.ActiveView() != tui.ViewConfig {
		t.Fatalf("after 2nd Tab: view = %s, want config", s.ActiveView())
	}
	s.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if s.ActiveView() != tui.ViewJobs {
		t.Fatalf("after Shift+Tab: view = %s, want jobs", s.ActiveView())
	}
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}})
	if s.ActiveView() != tui.ViewChat {
		t.Fatalf("after '1': view = %s, want chat", s.ActiveView())
	}

	for _, r := range "check port 2?" {
		s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	if s.ActiveView() != tui.ViewChat {
		t.Fatalf("typing '2' in composer switched tab to %s", s.ActiveView())
	}
	if s.HasModal() {
		t.Fatal("typing '?' mid-sentence opened help modal")
	}
	s.Update(tea.KeyMsg{Type: tea.KeyCtrlJ})
	for _, r := range "line2" {
		s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	s.Update(tea.KeyMsg{Type: tea.KeyTab})
	if s.ActiveView() != tui.ViewApprovals {
		t.Fatalf("Tab should switch views even with composer text; got %s", s.ActiveView())
	}
}

func TestHelpInlineViewAndCustomModalLayer(t *testing.T) {
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 90, Height: 42})

	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if !s.HasInline() || s.HasModal() {
		t.Fatalf("expected inline help view open after '?' (inline=%v modal=%v)", s.HasInline(), s.HasModal())
	}
	frame := s.View()
	if !strings.Contains(frame, "Keyboard shortcuts") || !strings.Contains(frame, "Navigation") || !strings.Contains(frame, "Jobs & Config") {
		t.Fatalf("help view content missing:\n%s", frame)
	}
	for _, banned := range []string{"PgUp", "PgDn", "Home", "End", "F1", "Alt+1"} {
		if strings.Contains(frame, banned) {
			t.Fatalf("help view advertised non-MacBook shortcut %q:\n%s", banned, frame)
		}
	}
	if !strings.Contains(frame, "web-01 · Staging") || !strings.Contains(frame, "Sandbox: on") {
		t.Fatalf("top status bar missing while inline help open:\n%s", frame)
	}
	s.Update(tui.AgentEventsMsg{Events: []agent.Event{{
		Kind: agent.EventToolFinished,
		Tool: &agent.ToolEvent{CallID: "c1", Name: "web_fetch", Status: agent.ToolOK, Lines: 5, Taint: "web_fetch:example.com"},
	}}})
	if len(s.Status().Taint) != 1 || s.Status().Taint[0].Label != "web_fetch:example.com" {
		t.Fatalf("expected taint updated while inline view open; got %+v", s.Status().Taint)
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if s.HasInline() {
		t.Fatal("expected inline help closed after Esc")
	}

	s.Update(tui.OpenModalMsg{Modal: tui.NewConfirmModal("Confirm test?", []string{"Body"}, "Confirm", th, nil)})
	if !s.HasModal() {
		t.Fatal("OpenModalMsg did not open modal")
	}
	s.Update(tui.CloseModalMsg{})
	if s.HasModal() {
		t.Fatal("CloseModalMsg did not close modal")
	}
}

func TestHelpViewAt40ColumnsDoesNotClipDescriptions(t *testing.T) {
	for name, th := range map[string]tui.Theme{"plain": plainTheme(), "color": colorTheme(true)} {
		t.Run(name, func(t *testing.T) {
			frame := tui.NewHelpView(th).View(40, 100)
			assertFrameBounds(t, frame, 40, 100)
			plain := ansi.Strip(frame)
			if strings.Contains(plain, "…") {
				t.Fatalf("HelpView clipped text at 40 columns:\n%s", plain)
			}
			collapsed := flat(plain)
			for _, want := range []string{
				"Navigation",
				"Chat",
				"Approvals & Effect Cards",
				"Jobs & Config",
				"Open Config › Connection from Approvals, Jobs, or Config",
				"Config: change security profile inline",
			} {
				if !strings.Contains(collapsed, want) {
					t.Fatalf("HelpView at 40 columns missing %q:\n%s", want, plain)
				}
			}
		})
	}
}

func firstHelpBodyLine(t *testing.T, frame string) string {
	t.Helper()
	lines := strings.Split(ansi.Strip(frame), "\n")
	for i, line := range lines {
		if strings.Contains(line, "Keyboard shortcuts") && i+2 < len(lines) {
			return strings.TrimSpace(lines[i+2])
		}
	}
	t.Fatalf("could not find Help body in frame:\n%s", ansi.Strip(frame))
	return ""
}

func TestHelpViewScrollingAt40x18(t *testing.T) {
	for name, th := range map[string]tui.Theme{"plain": plainTheme(), "color": colorTheme(true)} {
		t.Run(name, func(t *testing.T) {
			s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 40, Height: 18})
			defer s.Close()

			s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
			if !s.HasInline() {
				t.Fatal("expected inline help view open after '?'")
			}

			frame := s.View()
			assertFrameBounds(t, frame, 40, 18)
			plain := ansi.Strip(frame)
			if !strings.Contains(plain, "↑↓ Scroll") {
				t.Fatalf("Help view missing scroll hint at 40x18:\n%s", plain)
			}
			topLine := firstHelpBodyLine(t, frame)
			if topLine != "Navigation" {
				t.Fatalf("initial first body line = %q, want Navigation\n%s", topLine, plain)
			}

			s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
			frame = s.View()
			assertFrameBounds(t, frame, 40, 18)
			afterJ := firstHelpBodyLine(t, frame)
			if afterJ == topLine {
				t.Fatalf("after j, first body line did not advance: %q\n%s", afterJ, ansi.Strip(frame))
			}

			s.Update(tea.KeyMsg{Type: tea.KeyCtrlD})
			frame = s.View()
			assertFrameBounds(t, frame, 40, 18)
			afterCtrlD := firstHelpBodyLine(t, frame)
			if afterCtrlD == afterJ {
				t.Fatalf("after Ctrl+D, first body line did not advance: %q\n%s", afterCtrlD, ansi.Strip(frame))
			}

			s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'g'}})
			frame = s.View()
			assertFrameBounds(t, frame, 40, 18)
			afterTop := firstHelpBodyLine(t, frame)
			if afterTop != "Navigation" {
				t.Fatalf("after g, first body line = %q, want Navigation\n%s", afterTop, ansi.Strip(frame))
			}

			s.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if s.HasInline() {
				t.Fatal("expected Esc to close inline Help view")
			}
		})
	}
}

func TestQuitAndClearCommands(t *testing.T) {
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 80, Height: 24})

	s.Update(tea.KeyMsg{Type: tea.KeyEsc})
	_, cmd := s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil || cmd() != tea.Quit() {
		t.Fatal("expected 'q' in browse mode to quit")
	}

	s = tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 80, Height: 24})
	s.Chat().AppendUser("hello")
	for _, r := range "/clear" {
		s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if strings.Contains(s.View(), "hello") {
		t.Fatalf("/clear did not clear visible transcript:\n%s", s.View())
	}
	for _, r := range "/exit" {
		s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	_, cmd = s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("expected /exit to ask to quit")
	}
	if _, cmd = s.Update(cmd()); cmd == nil || cmd() != tea.Quit() {
		t.Fatal("expected /exit to quit")
	}
}

func TestToolNavigationAndExpandCollapse(t *testing.T) {
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 90, Height: 24})
	s.Chat().ApplyEvent(agent.Event{
		Kind: agent.EventToolFinished,
		Tool: &agent.ToolEvent{CallID: "c1", Name: "file_read", Summary: "a.txt", Status: agent.ToolOK, Lines: 10, Bytes: 200},
	})
	s.Chat().ApplyEvent(agent.Event{
		Kind: agent.EventToolFinished,
		Tool: &agent.ToolEvent{CallID: "c2", Name: "shell", Summary: "df -h", Confinement: "confined", Decision: "allow", Status: agent.ToolOK, Lines: 8, Bytes: 320},
	})
	if s.Chat().ToolCount() != 2 {
		t.Fatalf("ToolCount = %d, want 2", s.Chat().ToolCount())
	}
	if s.Chat().SelectedToolExpanded() {
		t.Fatal("tool should start collapsed")
	}
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{']'}})
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	if !s.Chat().SelectedToolExpanded() {
		t.Fatal("expected selected tool expanded after 'e'")
	}
	frame := s.View()
	if !strings.Contains(frame, "Confinement") || !strings.Contains(frame, "320 bytes · 8 lines") {
		t.Fatalf("expanded tool details missing:\n%s", frame)
	}
	s.Update(tea.KeyMsg{Type: tea.KeyCtrlE})
	if s.Chat().SelectedToolExpanded() {
		t.Fatal("expected selected tool collapsed after Ctrl+E")
	}
}

func TestFollowModePauseAndResume(t *testing.T) {
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 80, Height: 16})
	for i := 1; i <= 30; i++ {
		s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: fmt.Sprintf("line-%02d\n", i)})
	}
	_ = s.View()
	if !s.Chat().Following() {
		t.Fatal("expected initial follow mode enabled")
	}
	if !strings.Contains(s.View(), "line-30") {
		t.Fatalf("expected bottom line visible in follow mode:\n%s", s.View())
	}

	s.Update(tea.KeyMsg{Type: tea.KeyPgUp})
	if s.Chat().Following() {
		t.Fatal("expected PgUp to pause follow mode")
	}
	before := s.View()
	if strings.Contains(before, "line-30") {
		t.Fatalf("expected viewport scrolled up away from bottom:\n%s", before)
	}

	s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: "line-31-brand-new\n"})
	if !s.Chat().HasNewOutput() {
		t.Fatal("expected HasNewOutput true after new output while follow paused")
	}
	paused := s.View()
	if !strings.Contains(paused, "New output below") {
		t.Fatalf("expected 'New output below' hint:\n%s", paused)
	}
	if strings.Contains(paused, "line-31-brand-new") {
		t.Fatalf("viewport jumped to bottom while follow was paused:\n%s", paused)
	}

	s.Update(tea.KeyMsg{Type: tea.KeyEnd})
	if !s.Chat().Following() || s.Chat().HasNewOutput() {
		t.Fatalf("expected follow resumed and hint cleared; following=%v hasNew=%v", s.Chat().Following(), s.Chat().HasNewOutput())
	}
	if !strings.Contains(s.View(), "line-31-brand-new") {
		t.Fatalf("expected latest line visible after End:\n%s", s.View())
	}
}

type blockingRunner struct {
	started  chan struct{}
	canceled chan struct{}
	bridge   *tui.EventBridge
}

func (r *blockingRunner) Run(ctx context.Context, _ string) (agent.TurnResult, error) {
	close(r.started)
	r.bridge.OnEvent(agent.Event{Kind: agent.EventText, Text: "working..."})
	<-ctx.Done()
	close(r.canceled)
	return agent.TurnResult{}, ctx.Err()
}

func (r *blockingRunner) Taint() []approval.TaintSource { return nil }

func TestTurnCancellationAndSecondCtrlCQuits(t *testing.T) {
	t.Run("first_esc_cancels_turn", func(t *testing.T) {
		th := plainTheme()
		bridge := tui.NewEventBridge(0, 0)
		runner := &blockingRunner{started: make(chan struct{}), canceled: make(chan struct{}), bridge: bridge}
		s := tui.New(tui.Options{Runner: runner, Events: bridge, Status: defaultStatus(), Theme: &th, Width: 80, Height: 24})
		defer s.Close()

		_, cmd := s.Update(tui.SubmitPromptMsg{Prompt: "long task"})
		if cmd == nil {
			t.Fatal("expected startTurn command")
		}
		<-runner.started
		if !strings.Contains(s.View(), "Thinking…") {
			t.Fatalf("expected running indicator while turn active:\n%s", s.View())
		}

		s.Update(tea.KeyMsg{Type: tea.KeyEsc})
		select {
		case <-runner.canceled:
		case <-time.After(time.Minute):
			t.Fatal("turn context was not cancelled by Esc")
		}

		drainUntilDone(t, s, bridge)
		if !strings.Contains(s.View(), "Turn cancelled.") {
			t.Fatalf("expected Turn cancelled notice:\n%s", s.View())
		}
	})

	t.Run("second_ctrl_c_quits", func(t *testing.T) {
		th := plainTheme()
		bridge := tui.NewEventBridge(0, 0)
		runner := &blockingRunner{started: make(chan struct{}), canceled: make(chan struct{}), bridge: bridge}
		s := tui.New(tui.Options{Runner: runner, Events: bridge, Status: defaultStatus(), Theme: &th, Width: 80, Height: 24})
		defer s.Close()

		s.Update(tui.SubmitPromptMsg{Prompt: "long task"})
		<-runner.started

		_, cmd1 := s.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
		if cmd1 != nil && cmd1() == tea.Quit() {
			t.Fatal("first Ctrl-C during running turn should cancel, not quit")
		}
		_, cmd2 := s.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
		if cmd2 == nil || cmd2() != tea.Quit() {
			t.Fatal("second Ctrl-C while cancelling should quit")
		}
		<-runner.canceled
	})
}

func drainUntilDone(t *testing.T, s *tui.Shell, bridge *tui.EventBridge) {
	t.Helper()
	deadline := time.After(time.Minute)
	for {
		done := make(chan tea.Msg, 1)
		go func() { done <- bridge.WaitCmd()() }()
		select {
		case msg := <-done:
			if msg == nil {
				return
			}
			s.Update(msg)
			if _, ok := msg.(tui.TurnFinishedMsg); ok {
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for TurnFinishedMsg")
		}
	}
}

func TestEventBridgeFloodBoundAndCoalescing(t *testing.T) {
	bridge := tui.NewEventBridge(16, 1024)
	defer bridge.Close()

	for i := 0; i < 5000; i++ {
		bridge.OnEvent(agent.Event{Kind: agent.EventText, Text: "abcd"})
	}
	queued, bufBytes, _, droppedB := bridge.Stats()
	if queued != 1 {
		t.Fatalf("expected 5000 consecutive text deltas coalesced into 1 entry, got %d", queued)
	}
	if bufBytes > 1024 {
		t.Fatalf("bufferedTextBytes = %d exceeds cap 1024", bufBytes)
	}
	if droppedB == 0 {
		t.Fatal("expected droppedBytes > 0 under 20KB text flood with 1KB cap")
	}

	msg := bridge.WaitCmd()().(tui.AgentEventsMsg)
	if msg.DroppedBytes != droppedB {
		t.Fatalf("AgentEventsMsg.DroppedBytes = %d, want %d", msg.DroppedBytes, droppedB)
	}

	for i := 0; i < 200; i++ {
		bridge.OnEvent(agent.Event{Kind: agent.EventNotice, Text: fmt.Sprintf("notice-%d", i)})
	}
	queued, _, droppedE, _ := bridge.Stats()
	if queued > 16 {
		t.Fatalf("queued events = %d exceeds cap 16", queued)
	}
	if droppedE == 0 {
		t.Fatal("expected droppedEvents > 0 under non-text event flood")
	}

	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Events: bridge, Theme: &th, Width: 80, Height: 24})
	evMsg := bridge.WaitCmd()().(tui.AgentEventsMsg)
	s.Update(evMsg)
	s.Update(tea.KeyMsg{Type: tea.KeyEsc})
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'g'}})
	if !strings.Contains(s.View(), "display buffer trimmed") {
		t.Fatalf("expected buffer-trimmed notice in view:\n%s", s.View())
	}
}

func TestBrokerRejectsWhenNotRunningOrClosed(t *testing.T) {
	req := approval.Request{
		ID:   "req-1",
		Card: approval.EffectCard{Action: "file_write", Reversibility: approval.Reversible, Tier: approval.Tier1},
	}
	b := tui.NewBroker()
	dec, err := b.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dec.Outcome != approval.Rejected || dec.Channel != "tui" || dec.Tier != approval.Tier1 {
		t.Fatalf("not-running Decide = %+v, want Rejected tier1 tui", dec)
	}

	b.Start()
	b.Close()
	dec, err = b.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dec.Outcome != approval.Rejected || dec.Channel != "tui" {
		t.Fatalf("closed Decide = %+v, want Rejected tui", dec)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dec, err = b.Decide(ctx, approval.Request{ID: "req-2"})
	if !errors.Is(err, context.Canceled) || dec.Outcome != approval.Rejected {
		t.Fatalf("cancelled Decide = (%+v, %v), want Rejected + context.Canceled", dec, err)
	}
}

type scriptedProvider struct {
	mu      sync.Mutex
	step    int
	replies []func(req provider.Request, onEvent func(provider.Event)) provider.Response
}

func (p *scriptedProvider) Name() string { return "scripted-fake" }

func (p *scriptedProvider) Chat(_ context.Context, req provider.Request, onEvent func(provider.Event)) (provider.Response, error) {
	p.mu.Lock()
	i := p.step
	p.step++
	p.mu.Unlock()
	if i >= len(p.replies) {
		return provider.Response{}, fmt.Errorf("unexpected request %d", i)
	}
	return p.replies[i](req, onEvent), nil
}

type noopTool struct {
	name    string
	setting string
	taint   string
	out     string
}

func (n noopTool) Name() string            { return n.name }
func (n noopTool) Description() string     { return "test tool" }
func (n noopTool) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (n noopTool) Effects(_ json.RawMessage) ([]sp.Effect, error) {
	return []sp.Effect{{Setting: n.setting, Target: "test-target", Detail: "check " + n.name}}, nil
}

func (n noopTool) LocalReadOnly() bool { return n.setting == sp.SettingReadCommands }
func (n noopTool) Run(_ context.Context, _ json.RawMessage) (tools.Result, error) {
	return tools.Result{Output: n.out, Taint: n.taint}, nil
}

func TestEndToEndAgentTurnInShell(t *testing.T) {
	tmp := t.TempDir()
	store, err := state.Open(filepath.Join(tmp, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	pol, err := sp.Resolve(sp.DefaultSelection())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := authority.New(context.Background(), store, authority.Options{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	reg := tools.NewRegistry()
	if err := reg.Register(noopTool{
		name:    "read_logs",
		setting: sp.SettingReadCommands,
		taint:   "log_inspect:/var/log/app.log",
		out:     "line1\nline2\nline3\n",
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(noopTool{
		name:    "restart_svc",
		setting: sp.SettingServiceChanges,
		out:     "restarted",
	}); err != nil {
		t.Fatal(err)
	}

	fake := &scriptedProvider{
		replies: []func(provider.Request, func(provider.Event)) provider.Response{
			func(_ provider.Request, onEvent func(provider.Event)) provider.Response {
				onEvent(provider.Event{Kind: provider.EventText, Text: "Checking logs first."})
				return provider.Response{
					Message: provider.Message{
						Role:    provider.RoleAssistant,
						Content: "Checking logs first.",
						ToolCalls: []provider.ToolCall{
							{ID: "call_read", Name: "read_logs", Arguments: json.RawMessage(`{}`)},
							{ID: "call_mut", Name: "restart_svc", Arguments: json.RawMessage(`{}`)},
						},
					},
					FinishReason: "tool_calls",
					Usage:        provider.Usage{InputTokens: 120, OutputTokens: 30},
				}
			},
			func(_ provider.Request, onEvent func(provider.Event)) provider.Response {
				onEvent(provider.Event{Kind: provider.EventText, Text: "Logs showed 3 lines; restart was skipped pending approval."})
				return provider.Response{
					Message:      provider.Message{Role: provider.RoleAssistant, Content: "Logs showed 3 lines; restart was skipped pending approval."},
					FinishReason: "stop",
					Usage:        provider.Usage{InputTokens: 180, OutputTokens: 20},
				}
			},
		},
	}

	bridge := tui.NewEventBridge(0, 0)
	broker := tui.NewBroker()
	ag, err := agent.New(agent.Options{
		Model:     provider.Model{Provider: fake, ID: "fake-primary"},
		Registry:  reg,
		Authority: auth,
		Broker:    broker,
		Observer:  bridge,
		Host:      "lab-01",
		WorkDir:   tmp,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	th := plainTheme()
	s := tui.New(tui.Options{
		Runner: ag,
		Events: bridge,
		Status: tui.StatusInfo{
			Target:  approval.Target{Host: "lab-01", Environment: "lab", Verified: true},
			Sandbox: sandbox.Status{Available: true, Mechanism: "seatbelt"},
			Profile: pol.Profile,
			Model:   "fake-primary",
		},
		Theme:  &th,
		Width:  120,
		Height: 30,
	})
	defer s.Close()

	for _, r := range "Check logs and restart nginx" {
		s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	_, cmd := s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("expected submit command")
	}
	s.Update(cmd())
	drainUntilDone(t, s, bridge)

	frame := ansi.Strip(s.View())
	assertFrameBounds(t, frame, 120, 30)
	for _, want := range []string{
		"lab-01 · Lab",
		"warning: tainted",
		"ok: Working",
		"read_logs",
		"restart_svc",
		"rejected",
		"Logs showed 3 lines; restart was skipped pending approval.",
		"Tokens",
		"300",
		"50",
	} {
		if !strings.Contains(frame, want) {
			t.Errorf("e2e frame missing %q:\n%s", want, frame)
		}
	}
	if s.Chat().ToolCount() != 2 {
		t.Fatalf("ToolCount = %d, want 2", s.Chat().ToolCount())
	}
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{']'}})
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	if !strings.Contains(s.View(), "Outcome") {
		t.Fatalf("expected expanded tool details:\n%s", s.View())
	}
	_ = os.RemoveAll(tmp)
}

func TestChatSlashCommandPaletteAndWideRail(t *testing.T) {
	th := colorTheme(true)
	st := defaultStatus()
	st.PolicyHash = "c8a54ba392b2abcdef"
	s := tui.New(tui.Options{Status: st, Theme: &th, Width: 120, Height: 30})
	defer s.Close()

	wide := ansi.Strip(s.View())
	assertFrameBounds(t, wide, 120, 30)
	for _, want := range []string{"Session", "web-01", "Activity", "Tokens", "c8a54ba392b2"} {
		if !strings.Contains(wide, want) {
			t.Fatalf("wide chat (120 cols) missing right context rail item %q:\n%s", want, wide)
		}
	}

	s.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	narrow := ansi.Strip(s.View())
	assertFrameBounds(t, narrow, 100, 30)
	if strings.Contains(narrow, "Activity") || strings.Contains(narrow, "Tokens") {
		t.Fatalf("right context rail should drop below 116 cols:\n%s", narrow)
	}

	// Open inline slash command palette.
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	pal := ansi.Strip(s.View())
	for _, want := range []string{"Commands", "1 of 14", "/connect", "/help", "/clear"} {
		if !strings.Contains(pal, want) {
			t.Fatalf("slash palette missing %q:\n%s", want, pal)
		}
	}

	// Filter to /help and run with Enter -> opens inline Help view.
	sendRunes(s, "hel")
	filtered := ansi.Strip(s.View())
	if !strings.Contains(filtered, "1 of 1") || !strings.Contains(filtered, "/help") {
		t.Fatalf("filtered slash palette unexpected:\n%s", filtered)
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	if !s.HasInline() || !strings.Contains(ansi.Strip(s.View()), "Keyboard shortcuts") {
		t.Fatalf("/help from slash palette did not open inline Help:\n%s", ansi.Strip(s.View()))
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if s.HasInline() {
		t.Fatal("Esc did not close inline Help")
	}

	// Esc dismisses slash palette while keeping input intact.
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	if !strings.Contains(ansi.Strip(s.View()), "Commands") {
		t.Fatalf("slash palette did not reopen:\n%s", ansi.Strip(s.View()))
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if strings.Contains(ansi.Strip(s.View()), "1 of 14") {
		t.Fatalf("Esc did not dismiss slash palette:\n%s", ansi.Strip(s.View()))
	}
}

func TestApprovalsSelectedCardPreviewAtWideWidth(t *testing.T) {
	clk := newFakeClock()
	th := colorTheme(true)
	req := sampleTier1Req(clk.Now())
	src := &staticSource{items: []tui.PendingApproval{{
		ID:      req.ID,
		Source:  "scheduler",
		Request: req,
	}}}

	s := tui.New(tui.Options{
		Status:          defaultStatus(),
		ApprovalSources: []tui.ApprovalSource{src},
		Theme:           &th,
		Now:             clk.Now,
		Width:           104,
		Height:          28,
	})
	defer s.Close()
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})

	wide := ansi.Strip(s.View())
	assertFrameBounds(t, wide, 104, 28)
	for _, want := range []string{"Approve once", "systemctl restart nginx", "↵ Enter opens"} {
		if !strings.Contains(wide, want) {
			t.Fatalf("wide Approvals view missing preview item %q:\n%s", want, wide)
		}
	}

	s.Update(tea.WindowSizeMsg{Width: 84, Height: 24})
	narrow := ansi.Strip(s.View())
	assertFrameBounds(t, narrow, 84, 24)
	if strings.Contains(narrow, "↵ Enter opens") {
		t.Fatalf("Approvals preview panel should hide below 100 cols:\n%s", narrow)
	}
}
