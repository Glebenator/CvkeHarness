package tui_test

import (
	"context"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/tui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func TestWorkspaceArrowsAndLocalFocus(t *testing.T) {
	home, dir := privateTempHome(t)
	writeSampleV2Config(t, dir, sp.ProfileReasonable, true)
	th := plainTheme()
	s := newSaveRig(t, tui.ConfigOptions{ConfigDir: dir, HomeDir: home}, tui.Options{Views: map[tui.ViewID]tui.View{
		tui.ViewJobs: tui.NewJobsView(tui.JobsOptions{Theme: th}),
	}}, th, 80, 24).s
	left := tea.KeyMsg{Type: tea.KeyLeft}
	for _, step := range []struct {
		key  tea.KeyMsg
		want string
	}{
		{keyRight, "[2 Approvals]"}, {keyRight, "[Scheduled"}, {keyRight, "[Blocked"}, {keyRight, "[Recovery"},
		{keyRight, "> Connection"}, {keyDown, "> Security profile"}, {keyEnter, "Extra strict"},
		{keyRight, "Extra strict"}, {keyEsc, "> Security profile"}, {keyDown, "> Doctor"},
		{left, "[Recovery"}, {left, "[Blocked"}, {left, "[Scheduled"}, {left, "[2 Approvals]"}, {left, "[1 Chat]"},
	} {
		sendKey(s, step.key)
		if f := frameOf(s); !strings.Contains(f, step.want) {
			t.Fatalf("%v: missing %q\n%s", step.key, step.want, f)
		}
	}
}

func TestQuickCheckDraftAcrossSizes(t *testing.T) {
	for _, th := range []tui.Theme{plainTheme(), colorTheme(true), colorTheme(false)} {
		for _, w := range []int{40, 60, 80, 120} {
			st := defaultStatus()
			st.AutoChanges = true
			s := tui.New(tui.Options{Status: st, Theme: &th, Width: w, Height: 20, InitialNotices: []string{"Review policy"}})
			start := frameOf(s)
			assertFrameBounds(t, start, w, 20)
			if !strings.Contains(start, "Review policy") || !strings.Contains(start, "Host health") || strings.Contains(start, "Changes require approval") {
				t.Fatalf("initial state:\n%s", start)
			}
			s.Update(keyDown)
			s.Update(keyDown)
			s.Update(keyEnter)
			draft := frameOf(s)
			if s.Running() || !strings.Contains(draft, "Inspect Docker") {
				t.Fatalf("draft at %d:\n%s", w, draft)
			}
			assertFrameBounds(t, draft, w, 20)
			_, cmd := s.Update(keyEnter)
			if cmd == nil {
				t.Fatal("second Enter did not submit")
			}
			msg, ok := cmd().(tui.SubmitPromptMsg)
			if !ok || !strings.HasSuffix(msg.Prompt, "Make no changes.") {
				t.Fatalf("submit = %+v", msg)
			}
			s.Close()
		}
	}
}

func TestHistoryRestoresDraftAndKeepsArrowEditing(t *testing.T) {
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th})
	defer s.Close()
	s.Chat().AppendUser("first")
	s.Chat().AppendNotice("not a prompt")
	s.Chat().AppendUser("second")
	_ = s.View()
	sendRunes(s, "query 2")
	for _, step := range []struct {
		k    tea.KeyMsg
		want string
	}{
		{keyUp, "second"}, {keyUp, "first"}, {keyDown, "second"}, {keyDown, "query 2"},
		{tea.KeyMsg{Type: tea.KeyLeft}, "query 2"}, {runeKey("1"), "query 12"},
	} {
		s.Update(step.k)
		if f := frameOf(s); !strings.Contains(lineWith(f, "›"), step.want) {
			t.Fatalf("%v: expected draft %q\n%s", step.k, step.want, f)
		}
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEnd})
	s.Update(tea.KeyMsg{Type: tea.KeyCtrlJ})
	sendRunes(s, "another line")
	s.Update(keyUp)
	if f := frameOf(s); !strings.Contains(f, "Line 1 of 2") || !strings.Contains(f, "another line") {
		t.Fatalf("multiline navigation:\n%s", f)
	}
	s.Update(keyUp)
	s.Update(keyDown)
	_, cmd := s.Update(keyEnter)
	if got := cmd().(tui.SubmitPromptMsg).Prompt; got != "query 12\nanother line" {
		t.Fatalf("restored %q", got)
	}
}

func TestDraftWhileRunningNeverAutoSubmits(t *testing.T) {
	c := tui.NewChatView(plainTheme())
	c.SetRunning(true, false)
	c.Update(runeKey("explain that"))
	if _, cmd := c.Update(keyEnter); cmd != nil {
		t.Fatal("sent while running")
	}
	c.SetRunning(false, false)
	if !strings.Contains(c.View(80, 20), "explain that") {
		t.Fatal("follow-up was lost")
	}
	_, cmd := c.Update(keyEnter)
	if cmd == nil || cmd().(tui.SubmitPromptMsg).Prompt != "explain that" {
		t.Fatal("could not send follow-up")
	}
}

func TestArrowCancelInConfirmation(t *testing.T) {
	clk := newFakeClock()
	th := plainTheme()
	s := tui.New(tui.Options{Theme: &th, Now: clk.Now})
	defer s.Close()
	s.PushModal(tui.NewConfirmModal("Run?", nil, "Run", th, func() tea.Cmd { t.Fatal("confirmed instead of cancelling"); return nil }))
	_ = s.View()
	clk.Advance(tui.DefaultInputGuard)
	s.Update(keyRight)
	s.Update(keyEnter)
	if s.HasModal() || s.ActiveView() != tui.ViewChat {
		t.Fatal("arrow escaped the confirmation")
	}
}

func TestOllamaKeylessSetupAndEditing(t *testing.T) {
	home, dir := privateTempHome(t)
	const model = "lab:latest"
	calls := 0
	check := func(_ context.Context, p connection.Provider, base, key string) connection.CheckResult {
		if p.ID == "lmstudio" {
			return connection.CheckResult{State: connection.Unreachable}
		}
		if p.ID != "ollama" || key != "" || base != "http://localhost:11435/v1" {
			t.Fatalf("unexpected connection %s %s", p.ID, base)
		}
		calls++
		return connection.CheckResult{State: connection.KeyWorks, Models: []string{model}}
	}
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: dir, HomeDir: home, Check: check}, tui.Options{StartupBlock: tui.ChatBlock{Kind: tui.ChatNotConnected}}, plainTheme(), 100, 30)
	s := r.s
	sendKey(s, keyEnter)
	for _, p := range connection.Providers() {
		if p.ID == "ollama" {
			break
		}
		sendKey(s, keyDown)
	}
	sendKey(s, keyEnter)
	if !strings.Contains(r.frame(), "http://localhost:11434/v1") {
		t.Fatal(r.frame())
	}
	sendKey(s, keyUp)
	sendKey(s, keyEnter)
	for range 3 {
		sendKey(s, tea.KeyMsg{Type: tea.KeyLeft})
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyBackspace})
	sendKey(s, runeKey("5"))
	if !strings.Contains(r.frame(), "11435▏/v1") {
		t.Fatal(r.frame())
	}
	sendKey(s, keyEnter)
	sendKey(s, keyDown)
	sendKey(s, keyEnter)
	if !strings.Contains(r.frame(), model) {
		t.Fatal(r.frame())
	}
	sendKey(s, keyEnter)
	pressSave(s)
	cfg, err := config.LoadFromDir(dir)
	if err != nil || cfg.CheckReady() != nil || calls < 2 || len(r.got) != 1 {
		t.Fatalf("saved config: %v (%d checks)\n%s", err, calls, r.frame())
	}
	conn := cfg.Connections[cfg.Models.Primary.Connection]
	if conn.Provider != "ollama" || !conn.APIKey.IsZero() || cfg.Models.Primary.Model != model || conn.BaseURL != "http://localhost:11435/v1" {
		t.Fatalf("wrong connection: %+v", conn)
	}
}

func TestQuickStartsScrollAndStageDrafts(t *testing.T) {
	th := plainTheme()
	for _, tc := range []struct{ command, want string }{
		{"/project", "current working directory"},
		{"/plan", "rollback procedure"},
		{"/updates", "local metadata"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 60, Height: 20})
			defer s.Close()
			_ = s.View()
			if tc.command == "/updates" {
				s.Update(keyUp)
				if f := s.View(); !strings.Contains(f, "> Maintenance") || !strings.Contains(f, "3–7 of 7") {
					t.Fatalf("last choice not visible:\n%s", f)
				}
			} else {
				sendRunes(s, tc.command)
			}
			if _, cmd := s.Update(keyEnter); cmd != nil || s.Running() {
				t.Fatal("selection should only fill the composer")
			}
			_, cmd := s.Update(keyEnter)
			if cmd == nil {
				t.Fatal("draft missing")
			}
			msg, ok := cmd().(tui.SubmitPromptMsg)
			if !ok || !strings.Contains(msg.Prompt, tc.want) || !strings.HasSuffix(msg.Prompt, "Make no changes.") {
				t.Fatalf("wrong prompt: %q", msg.Prompt)
			}
		})
	}
}
