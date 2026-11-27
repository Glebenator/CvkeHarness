package tui_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/tui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

func writeSampleV2Config(t *testing.T, cfgDir string, profile sp.Profile, withFast bool) *config.Config {
	t.Helper()
	cfg := &config.Config{
		Version: config.SchemaVersion,
		Connections: map[string]config.Connection{
			"openrouter": {Name: "OpenRouter", Provider: "openrouter", APIKey: "env://OPENROUTER_API_KEY"},
		},
		Models: config.ModelsConfig{
			Primary: config.ModelBinding{Connection: "openrouter", Model: "anthropic/claude-sonnet-4.6"},
		},
		Security: &sp.Selection{Version: sp.SchemaVersion, Profile: profile},
		Sandbox:  config.SandboxPreferred,
		Target:   &config.TargetConfig{ID: "web-01", Environment: "staging"},
	}
	if withFast {
		cfg.Models.Fast = config.ModelBinding{Connection: "openrouter", Model: "anthropic/claude-haiku-4.5"}
	}
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestConfigDoctorViewOptInSecretVerifyAndProblemState(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)

	const rawSecret = "sk-or-v1-config-view-secret-never-shown-0123456789"
	t.Setenv("OPENROUTER_API_KEY", rawSecret)

	var resolveCalls atomic.Int32
	th := plainTheme()
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme:     th,
		ConfigDir: cfgDir,
		HomeDir:   home,
		RunDoctor: func(ctx context.Context, noResolve bool) doctor.Report {
			if !noResolve {
				resolveCalls.Add(1)
			}
			rep := stubDoctorOK(home, cfgDir)(ctx, noResolve)
			// Inject one problem with next step in the top Sandbox group so it renders immediately.
			rep.Checks = append([]doctor.Check{{
				Group: "Sandbox", ID: "sandbox.extra", Name: "Test problem",
				Status: doctor.StatusProblem, Message: "example check failed", NextStep: "Fix example setting.",
			}}, rep.Checks...)
			rep.Summary.Problems++
			return rep
		},
	})
	s := tui.New(tui.Options{
		Status: defaultStatus(),
		Views:  map[tui.ViewID]tui.View{tui.ViewConfig: cv},
		Theme:  &th,
		Width:  100,
		Height: 30,
	})

	// Entering Config view runs doctor with --no-resolve (opt-in helper verification).
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	if resolveCalls.Load() != 0 {
		t.Fatalf("secret helpers ran without opt-in (calls=%d)", resolveCalls.Load())
	}
	frame := s.View()
	for _, want := range []string{
		"Settings",
		"edit this file, then press r",
		"Fast uses Primary",
		"env://OPENROUTER_API_KEY",
		"reasonable",
		"1 problem(s)",
		"[FAIL]",
		"Next: Fix example setting.",
		"--no-resolve",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("Config/Doctor view missing %q:\n%s", want, frame)
		}
	}
	// Secret value and its exact length (50) must never appear.
	if strings.Contains(frame, rawSecret) || strings.Contains(frame, fmt.Sprintf("%d", len(rawSecret))) {
		t.Fatalf("Config/Doctor leaked secret value or length:\n%s", frame)
	}

	// Pressing 'r' still uses --no-resolve.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	if resolveCalls.Load() != 0 {
		t.Fatalf("refresh ran secret helpers without 'v' (calls=%d)", resolveCalls.Load())
	}

	// Pressing 'v' opts into secret helper verification.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	if resolveCalls.Load() != 1 {
		t.Fatalf("pressing 'v' did not run secret helper verification (calls=%d)", resolveCalls.Load())
	}
	vFrame := s.View()
	if !strings.Contains(vFrame, "Secret helpers checked") || strings.Contains(vFrame, rawSecret) {
		t.Fatalf("after 'v', unexpected frame:\n%s", vFrame)
	}
}

func TestConfigProfileChangeRequiresConfirmationAndSaves(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, true)
	clk := newFakeClock()
	th := plainTheme()
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme:           th,
		ConfigDir:       cfgDir,
		HomeDir:         home,
		RunDoctor:       stubDoctorOK(home, cfgDir),
		PinnedJobsCount: func(context.Context, string) int { return 2 },
	})
	s := tui.New(tui.Options{
		Status: defaultStatus(),
		Views:  map[tui.ViewID]tui.View{tui.ViewConfig: cv},
		Theme:  &th,
		Now:    clk.Now,
		Width:  100,
		Height: 30,
	})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})

	// Open profile picker with 'p', move up to extra_strict, press Enter.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if !s.HasModal() || !strings.Contains(s.View(), "Select Security Profile") {
		t.Fatalf("expected profile picker modal:\n%s", s.View())
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyUp})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	// Explicit confirmation modal must state policy hash change & pinned jobs repinning.
	confirmFrame := s.View()
	for _, want := range []string{"Change security profile?", "The policy hash changes", "2 scheduled job(s) are pinned", "jobs repin", "policy ack"} {
		if !strings.Contains(confirmFrame, want) {
			t.Fatalf("confirmation modal missing %q:\n%s", want, confirmFrame)
		}
	}

	// Cancelling must leave config.yaml unchanged.
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil || loaded.Security.Profile != sp.ProfileReasonable {
		t.Fatalf("cancelled profile change mutated config: %+v (err=%v)", loaded, err)
	}

	// Confirming writes through config.SaveToDir and updates status bar.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	sendKey(s, tea.KeyMsg{Type: tea.KeyUp})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	_ = s.View()
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})

	loaded, err = config.LoadFromDir(cfgDir)
	if err != nil || loaded.Security.Profile != sp.ProfileExtraStrict {
		t.Fatalf("confirmed profile = %v (err=%v), want extra_strict", loaded.Security, err)
	}
	if s.Status().Profile != sp.ProfileExtraStrict {
		t.Fatalf("Shell status profile = %s, want extra_strict", s.Status().Profile)
	}
}

func TestConfigDoctorHostileStringsSanitized(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	const rawSecret = "cvke-doc-hostile-secret-7766554433"
	secrets.RegisterLiteral(rawSecret)
	hostile := "\x1b[31mRED\x1b[0m\x1b]8;;https://evil.invalid\x07LINK\x1b]8;;\x07\u202Ebidi\u2066\U000E0041 " + rawSecret + " " + strings.Repeat("Q", 5000)

	th := plainTheme()
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme: th, ConfigDir: cfgDir, HomeDir: home,
		RunDoctor: func(context.Context, bool) doctor.Report {
			return doctor.Report{
				Platform: "darwin/arm64",
				Summary:  doctor.Summary{Problems: 1},
				Checks: []doctor.Check{{
					Group: hostile, ID: "x", Name: hostile, Status: doctor.StatusProblem, Message: hostile, NextStep: hostile,
				}},
			}
		},
	})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Width: 100, Height: 30})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	frame := s.View()
	assertFrameBounds(t, frame, 100, 30)
	for _, bad := range []string{"\x1b", "evil.invalid", rawSecret, "\u202E", "\u2066", "\U000E0041"} {
		if strings.Contains(frame, bad) {
			t.Errorf("Config/Doctor frame leaked %q", bad)
		}
	}
	if strings.Contains(ansi.Strip(frame), strings.Repeat("Q", 200)) {
		t.Error("Config/Doctor failed to bound 5000-char string")
	}
}

func TestConfigDoctorGoldenSnapshots(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	db, err := state.Open(cfgDir + "/state.db")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	th := plainTheme()
	for _, sz := range [][2]int{{100, 30}, {80, 24}} {
		w, h := sz[0], sz[1]
		cv := tui.NewConfigView(tui.ConfigOptions{
			Theme: th, ConfigDir: cfgDir, HomeDir: home,
			RunDoctor: stubDoctorOK(home, cfgDir),
		})
		s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Width: w, Height: h})
		sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
		frame := s.View()
		assertFrameBounds(t, frame, w, h)
		assertGolden(t, fmt.Sprintf("config_doctor_%dx%d", w, h), frame)
	}
}

// openProfileConfirm drives Config → p → extra_strict and returns the
// confirmation frame.
func openProfileConfirm(t *testing.T, s *tui.Shell) string {
	t.Helper()
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if !s.HasModal() {
		t.Fatalf("profile picker did not open:\n%s", s.View())
	}
	for range len(sp.Profiles()) {
		sendKey(s, tea.KeyMsg{Type: tea.KeyUp})
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	return s.View()
}

// TestConfigProfileChangeClearsOverrides is C4.2: switching profile goes
// through ApplyProfile, so less_strict + filesystem.delete: allow →
// extra_strict does not keep the override, and the dialog says so.
func TestConfigProfileChangeClearsOverrides(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	cfg := writeSampleV2Config(t, cfgDir, sp.ProfileLessStrict, false)
	if err := cfg.Security.SetOverride(sp.SettingFileDelete, "allow"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
	clk := newFakeClock()
	th := plainTheme()
	cv := tui.NewConfigView(tui.ConfigOptions{Theme: th, ConfigDir: cfgDir, HomeDir: home, RunDoctor: stubDoctorOK(home, cfgDir)})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Now: clk.Now, Width: 100, Height: 40})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	frame := openProfileConfirm(t, s)
	for _, want := range []string{"Custom overrides that will be cleared (1):", sp.SettingFileDelete + ": allow", "repin", "policy ack"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("confirmation lacks %q:\n%s", want, frame)
		}
	}
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Security.Profile != sp.ProfileExtraStrict || len(loaded.Security.Overrides) != 0 {
		t.Fatalf("saved selection = %+v, want extra_strict without overrides", loaded.Security)
	}
	pol, err := loaded.EffectiveSecurity()
	if err != nil {
		t.Fatal(err)
	}
	if got := pol.Decision(sp.SettingFileDelete); got != sp.DecisionDeny {
		t.Fatalf("filesystem.delete under the new policy = %v, want deny", got)
	}
	if s.Status().Profile != sp.ProfileExtraStrict || s.Status().PolicyHash != pol.Hash {
		t.Fatalf("status = %s/%s, want extra_strict/%s", s.Status().Profile, s.Status().PolicyHash, pol.Hash)
	}
}

// heldRunner holds a turn open until release is closed.
type heldRunner struct{ release chan struct{} }

func (b heldRunner) Run(ctx context.Context, _ string) (agent.TurnResult, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return agent.TurnResult{}, ctx.Err()
}
func (heldRunner) Taint() []approval.TaintSource { return nil }

// TestConfigProfileChangeRefusedWhileBusy is C4: the profile cannot change
// while a turn is running, and the reason is shown.
func TestConfigProfileChangeRefusedWhileBusy(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	th := plainTheme()
	run := heldRunner{release: make(chan struct{})}
	defer close(run.release)
	var rebuilds atomic.Int32
	cv := tui.NewConfigView(tui.ConfigOptions{Theme: th, ConfigDir: cfgDir, HomeDir: home, RunDoctor: stubDoctorOK(home, cfgDir)})
	s := tui.New(tui.Options{
		Runner: run, Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Width: 100, Height: 30,
		OnConfigReady: func(*config.Config) (tui.TurnRunner, tui.StatusInfo, []string, error) {
			rebuilds.Add(1)
			return run, defaultStatus(), nil, nil
		},
	})
	defer s.Close()
	s.Update(tui.SubmitPromptMsg{Prompt: "long task"})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}, Alt: true})
	if s.ActiveView() != tui.ViewConfig {
		t.Fatalf("active view = %s", s.ActiveView())
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	frame := s.View()
	if s.HasModal() || !strings.Contains(frame, "cannot change now: a turn is running") {
		t.Fatalf("profile change was not refused while a turn runs:\n%s", frame)
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'w'}})
	if s.ActiveView() != tui.ViewConfig || rebuilds.Load() != 0 {
		t.Fatalf("wizard opened or session rebuilt during a turn (view %s, rebuilds %d)", s.ActiveView(), rebuilds.Load())
	}
}

// TestConfigReloadRebuildFailureBlocksChat is QC1: if the session cannot be
// rebuilt for the new policy, Chat refuses turns instead of running the
// old one, and the status bar does not claim a profile.
func TestConfigReloadRebuildFailureBlocksChat(t *testing.T) {
	th := plainTheme()
	var ran atomic.Int32
	old := countingRunner{n: &ran}
	s := tui.New(tui.Options{
		Runner: old, Status: defaultStatus(), Theme: &th, Width: 100, Height: 30,
		OnConfigReady: func(*config.Config) (tui.TurnRunner, tui.StatusInfo, []string, error) {
			return nil, tui.StatusInfo{}, nil, errors.New("authority: database is locked")
		},
	})
	defer s.Close()
	s.Update(tui.ConfigReloadedMsg{Config: &config.Config{}, Policy: sp.EffectivePolicy{Profile: sp.ProfileExtraStrict}})
	frame := s.View()
	if !strings.Contains(frame, "[SESSION BLOCKED]") || strings.Contains(frame, "extra_strict") {
		t.Fatalf("status after a failed rebuild:\n%s", frame)
	}
	s.Update(tui.SubmitPromptMsg{Prompt: "delete things"})
	frame = s.View()
	if ran.Load() != 0 || !strings.Contains(frame, "Chat is blocked") {
		t.Fatalf("turn ran on the old session after a failed rebuild (runs %d):\n%s", ran.Load(), frame)
	}
	// n7: the cause is shown once; later messages get a one-line pointer.
	s.Update(tui.SubmitPromptMsg{Prompt: "again"})
	if frame := s.View(); strings.Count(frame, "database is locked") != 1 || strings.Count(frame, "Chat is blocked (see above).") != 2 {
		t.Fatalf("blocked chat repeated its cause:\n%s", frame)
	}
}

type countingRunner struct{ n *atomic.Int32 }

func (c countingRunner) Run(context.Context, string) (agent.TurnResult, error) {
	c.n.Add(1)
	return agent.TurnResult{}, nil
}
func (countingRunner) Taint() []approval.TaintSource { return nil }

// TestConfirmModalInputGuardAndPaste is I4: a double Enter (type-ahead) and
// pasted text cannot answer a confirmation dialog.
func TestConfirmModalInputGuardAndPaste(t *testing.T) {
	clk := newFakeClock()
	th := plainTheme()
	var confirmed atomic.Int32
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Now: clk.Now, Width: 100, Height: 30})
	open := func() {
		s.Update(tui.OpenModalMsg{Modal: tui.NewConfirmModal("Run job now?", []string{"nightly"}, "run now", th, func() tea.Cmd {
			confirmed.Add(1)
			return nil
		})})
	}
	open()
	// Enter before the dialog was ever drawn, then right after it was.
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	_ = s.View()
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	clk.Advance(tui.DefaultInputGuard / 2)
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if confirmed.Load() != 0 || !s.HasModal() {
		t.Fatalf("type-ahead confirmed the dialog (confirmed %d)", confirmed.Load())
	}
	clk.Advance(tui.DefaultInputGuard)
	for _, paste := range []string{"y", "\r", "yes"} {
		s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(paste), Paste: true})
	}
	if confirmed.Load() != 0 || !s.HasModal() {
		t.Fatalf("pasted text answered the dialog (confirmed %d)", confirmed.Load())
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if confirmed.Load() != 1 || s.HasModal() {
		t.Fatalf("typed Enter after the guard: confirmed %d, open %v", confirmed.Load(), s.HasModal())
	}
}

// TestConfirmModalNeverHidesPrompt: a dialog taller than the terminal keeps
// its prompt, says how much is hidden and refuses to confirm.
func TestConfirmModalNeverHidesPrompt(t *testing.T) {
	clk := newFakeClock()
	th := plainTheme()
	lines := make([]string, 40)
	for i := range lines {
		lines[i] = fmt.Sprintf("override line %d", i)
	}
	confirmed := false
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Now: clk.Now, Width: 80, Height: 20})
	s.Update(tui.OpenModalMsg{Modal: tui.NewConfirmModal("Change?", lines, "save", th, func() tea.Cmd { confirmed = true; return nil })})
	frame := s.View()
	assertFrameBounds(t, frame, 80, 20)
	if !strings.Contains(frame, "enlarge the terminal to confirm") || !strings.Contains(frame, "Esc to cancel") {
		t.Fatalf("clipped dialog lacks its notice or cancel prompt:\n%s", frame)
	}
	clk.Advance(tui.DefaultInputGuard)
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if confirmed || !s.HasModal() {
		t.Fatal("a clipped dialog was confirmed")
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if s.HasModal() {
		t.Fatal("Esc did not cancel the clipped dialog")
	}
}

// TestConfigDoctorWrapsMessagesAndNextSteps is m3: long doctor messages and
// their next steps wrap instead of being clipped.
func TestConfigDoctorWrapsMessagesAndNextSteps(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	th := plainTheme()
	long := "the scheduler cannot reach the state database because another process holds the write lock for longer than allowed"
	next := "Stop the other cvkeharness process, then run cvkeharness doctor again and finally restart the scheduler daemon"
	cv := tui.NewConfigView(tui.ConfigOptions{Theme: th, ConfigDir: cfgDir, HomeDir: home, RunDoctor: func(context.Context, bool) doctor.Report {
		return doctor.Report{Platform: "darwin/arm64", Summary: doctor.Summary{Problems: 1}, Checks: []doctor.Check{{
			Group: "State", ID: "x", Name: "State lock", Status: doctor.StatusProblem, Message: long, NextStep: next,
		}}}
	}})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Width: 100, Height: 30})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	frame := s.View()
	assertFrameBounds(t, frame, 100, 30)
	flat := strings.Join(strings.Fields(frame), " ")
	for _, want := range []string{long, "Next: " + next} {
		if !strings.Contains(flat, want) {
			t.Fatalf("doctor text clipped, missing %q:\n%s", want, frame)
		}
	}
}

// TestF1OpensHelpWhileDrafting is m3: "?" is a character in a draft, F1
// opens help everywhere and the footer says so.
func TestF1OpensHelpWhileDrafting(t *testing.T) {
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 100, Height: 30})
	sendRunes(s, "why?")
	if s.HasModal() {
		t.Fatal("? in a draft opened help")
	}
	if frame := s.View(); !strings.Contains(frame, "why?") || !strings.Contains(frame, "F1 help") {
		t.Fatalf("draft or F1 hint missing:\n%s", frame)
	}
	s.Update(tea.KeyMsg{Type: tea.KeyF1})
	if !s.HasModal() || !strings.Contains(s.View(), "Keyboard Shortcuts") {
		t.Fatalf("F1 did not open help while drafting:\n%s", s.View())
	}
	s.Update(tea.KeyMsg{Type: tea.KeyF1})
	if s.HasModal() {
		t.Fatal("F1 did not close help")
	}
}

// Wording: Esc cancels with "Cancelling turn."; Ctrl+C is mentioned only
// when Ctrl+C started the cancel.
func TestCancelNoticeMentionsCtrlCOnlyAfterCtrlC(t *testing.T) {
	for _, tc := range []struct {
		key        tea.KeyMsg
		want, deny string
	}{
		{tea.KeyMsg{Type: tea.KeyEsc}, "Cancelling turn.", "Ctrl+C again"},
		{tea.KeyMsg{Type: tea.KeyCtrlC}, "Cancelling turn. Press Ctrl+C again to quit.", ""},
	} {
		th := plainTheme()
		run := heldRunner{release: make(chan struct{})}
		s := tui.New(tui.Options{Runner: run, Status: defaultStatus(), Theme: &th, Width: 100, Height: 30})
		s.Update(tui.SubmitPromptMsg{Prompt: "long task"})
		s.Update(tc.key)
		frame := s.View()
		if !strings.Contains(frame, tc.want) || (tc.deny != "" && strings.Contains(frame, tc.deny)) {
			t.Errorf("after %s:\n%s", tc.key, frame)
		}
		close(run.release)
		s.Close()
	}
}
