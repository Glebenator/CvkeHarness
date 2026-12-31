// Tests Config/Doctor secret-helper opt-in, profile switching, confirmation modals, and snapshots.

package tui_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/sandbox"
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

func stubConfigDoctorOK(home, cfgDir string) func(context.Context, bool) doctor.Report {
	return func(ctx context.Context, verifyHelpers bool) doctor.Report {
		return doctor.Run(ctx, doctor.Options{
			ConfigDir:   cfgDir,
			HomeDir:     home,
			OS:          "darwin",
			Arch:        "arm64",
			SkipHelpers: !verifyHelpers,
			SandboxStatus: func() sandbox.Status {
				return sandbox.Status{Available: true, Mechanism: "seatbelt", Version: "darwin 25.5.0"}
			},
			Privileges:  func() doctor.HostPrivileges { return doctor.HostPrivileges{EUID: 501} },
			SocketProbe: func(string) bool { return false },
			TCPProbe:    func(string) bool { return false },
			LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
			TrustedPath: func() []string { return []string{"/usr/bin", "/bin"} },
		})
	}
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
		RunDoctor: func(ctx context.Context, verifyHelpers bool) doctor.Report {
			if verifyHelpers {
				resolveCalls.Add(1)
			}
			rep := stubConfigDoctorOK(home, cfgDir)(ctx, verifyHelpers)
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

	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	if resolveCalls.Load() != 0 {
		t.Fatalf("secret helpers ran without opt-in (calls=%d)", resolveCalls.Load())
	}
	frame := s.View()
	for _, want := range []string{
		"Settings",
		"config.yaml",
		"Fast uses Primary",
		"env://OPENROUTER_API_KEY",
		"Reasonable",
		"1 problem",
		"error:",
		"Next: Fix example setting.",
		"Checked env:// and file:// references. Press v to also run exec:// and keychain:// helpers.",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("Config/Doctor view missing %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, rawSecret) || strings.Contains(frame, fmt.Sprintf("%d", len(rawSecret))) {
		t.Fatalf("Config/Doctor leaked secret value or length:\n%s", frame)
	}

	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	if resolveCalls.Load() != 0 {
		t.Fatalf("refresh ran secret helpers without 'v' (calls=%d)", resolveCalls.Load())
	}

	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	if resolveCalls.Load() != 1 {
		t.Fatalf("pressing 'v' did not run secret helper verification (calls=%d)", resolveCalls.Load())
	}
	vFrame := s.View()
	if !strings.Contains(vFrame, "Also ran the exec:// and keychain:// helpers.") || strings.Contains(vFrame, rawSecret) {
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
		RunDoctor:       stubConfigDoctorOK(home, cfgDir),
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

	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if s.HasModal() || !strings.Contains(s.View(), "p Close") || !strings.Contains(s.View(), "Extra strict") {
		t.Fatalf("expected inline profile picker:\n%s", s.View())
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyUp})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	confirmFrame := s.View()
	confirmFlat := flat(confirmFrame)
	for _, want := range []string{"Change security profile?", "The policy hash changes", "2 scheduled jobs are pinned", "jobs repin", "policy ack"} {
		if !strings.Contains(confirmFlat, want) {
			t.Fatalf("confirmation modal missing %q:\n%s", want, confirmFrame)
		}
	}

	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil || loaded.Security.Profile != sp.ProfileReasonable {
		t.Fatalf("cancelled profile change mutated config: %+v (err=%v)", loaded, err)
	}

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
	backups, err := filepath.Glob(filepath.Join(cfgDir, "config.yaml.bak-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 1 {
		t.Fatalf("backups = %v, want 1 backup file", backups)
	}
}

func TestConfigProfileChangeDetectsExternalEdit(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	clk := newFakeClock()
	th := plainTheme()
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme:     th,
		ConfigDir: cfgDir,
		HomeDir:   home,
		RunDoctor: stubConfigDoctorOK(home, cfgDir),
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
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})

	external := writeSampleV2Config(t, cfgDir, sp.ProfileLessStrict, false)
	wantBytes, err := os.ReadFile(config.PathIn(cfgDir))
	if err != nil {
		t.Fatal(err)
	}

	sendKey(s, tea.KeyMsg{Type: tea.KeyUp})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	_ = s.View()
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})

	frame := s.View()
	if !strings.Contains(frame, config.ErrConfigChanged.Error()) {
		t.Fatalf("expected conflict error in frame:\n%s", frame)
	}
	gotBytes, err := os.ReadFile(config.PathIn(cfgDir))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != string(wantBytes) {
		t.Fatalf("config.yaml was overwritten on conflict (want profile %s)", external.Security.Profile)
	}
}

func TestConfigProfileChangeDetectsExternalEditBeforePickerOpens(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	clk := newFakeClock()
	th := plainTheme()
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme:     th,
		ConfigDir: cfgDir,
		HomeDir:   home,
		RunDoctor: stubConfigDoctorOK(home, cfgDir),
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

	external := writeSampleV2Config(t, cfgDir, sp.ProfileLessStrict, false)
	wantBytes, err := os.ReadFile(config.PathIn(cfgDir))
	if err != nil {
		t.Fatal(err)
	}

	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	sendKey(s, tea.KeyMsg{Type: tea.KeyUp})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	_ = s.View()
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})

	frame := s.View()
	if !strings.Contains(frame, config.ErrConfigChanged.Error()) {
		t.Fatalf("expected conflict error in frame:\n%s", frame)
	}
	gotBytes, err := os.ReadFile(config.PathIn(cfgDir))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != string(wantBytes) {
		t.Fatalf("config.yaml was overwritten on conflict (want profile %s)", external.Security.Profile)
	}
	backups, err := filepath.Glob(filepath.Join(cfgDir, "config.yaml.bak-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 0 {
		t.Fatalf("backup file created on conflict: %v", backups)
	}
}

func TestConfigProfileChangeBlocksUntilRefreshThenSavesSecondChange(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	clk := newFakeClock()
	th := plainTheme()
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme:     th,
		ConfigDir: cfgDir,
		HomeDir:   home,
		Now:       clk.Now,
		RunDoctor: stubConfigDoctorOK(home, cfgDir),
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

	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	sendKey(s, tea.KeyMsg{Type: tea.KeyUp})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	_ = s.View()
	clk.Advance(tui.DefaultInputGuard)

	_, saveCmd := s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if saveCmd == nil {
		t.Fatal("confirming profile change returned nil save cmd")
	}
	saveMsg := saveCmd()
	_, postSaveCmd := s.Update(saveMsg)
	if postSaveCmd == nil {
		t.Fatal("profile save completion returned nil refresh cmd")
	}
	if !strings.Contains(s.View(), "Saved security profile Extra strict") {
		t.Fatalf("expected save notice before refresh:\n%s", s.View())
	}

	_, pCmd := s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	driveCmd(s, pCmd)
	if s.HasModal() || strings.Contains(s.View(), "p Close") {
		t.Fatalf("pressing p before refresh opened picker:\n%s", s.View())
	}

	driveCmd(s, postSaveCmd)
	clk.Advance(time.Second)

	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if s.HasModal() || !strings.Contains(s.View(), "p Close") || !strings.Contains(s.View(), "LLM advisor") {
		t.Fatalf("expected inline profile picker after refresh:\n%s", s.View())
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
	sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	_ = s.View()
	clk.Advance(tui.DefaultInputGuard)
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})

	frame := s.View()
	if strings.Contains(frame, config.ErrConfigChanged.Error()) || strings.Contains(frame, "Error:") {
		t.Fatalf("unexpected error on second profile change:\n%s", frame)
	}
	if !strings.Contains(frame, "Saved security profile LLM advisor") {
		t.Fatalf("expected second save notice:\n%s", frame)
	}
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Security == nil || loaded.Security.Profile != sp.ProfileLLMAdvisor {
		t.Fatalf("loaded profile = %+v, want llm_advisor", loaded.Security)
	}
	backups, err := filepath.Glob(filepath.Join(cfgDir, "config.yaml.bak-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 2 {
		t.Fatalf("backups = %v, want 2 backup files", backups)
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
	t.Setenv("OPENROUTER_API_KEY", "sk-or-v1-config-golden-secret-0123456789")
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
			RunDoctor: stubConfigDoctorOK(home, cfgDir),
		})
		s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Width: w, Height: h})
		sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
		frame := s.View()
		assertFrameBounds(t, frame, w, h)
		assertGolden(t, fmt.Sprintf("config_doctor_%dx%d", w, h), frame)
	}
}

func openProfileConfirm(t *testing.T, s *tui.Shell) string {
	t.Helper()
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if s.HasModal() || !strings.Contains(s.View(), "p Close") {
		t.Fatalf("inline profile picker did not open:\n%s", s.View())
	}
	for range len(sp.Profiles()) {
		sendKey(s, tea.KeyMsg{Type: tea.KeyUp})
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	if !s.HasModal() {
		t.Fatalf("profile confirmation modal did not open:\n%s", s.View())
	}
	return s.View()
}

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
	cv := tui.NewConfigView(tui.ConfigOptions{Theme: th, ConfigDir: cfgDir, HomeDir: home, RunDoctor: stubConfigDoctorOK(home, cfgDir)})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Now: clk.Now, Width: 100, Height: 40})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	frame := openProfileConfirm(t, s)
	frameFlat := flat(frame)
	for _, want := range []string{"Custom overrides that will be cleared (1):", sp.SettingFileDelete + ": allow", "repin", "policy ack"} {
		if !strings.Contains(frameFlat, want) {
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

type heldRunner struct{ release chan struct{} }

func (b heldRunner) Run(ctx context.Context, _ string) (agent.TurnResult, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return agent.TurnResult{}, ctx.Err()
}
func (heldRunner) Taint() []approval.TaintSource { return nil }

func TestConfigProfileChangeRefusedWhileBusy(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	th := plainTheme()
	run := heldRunner{release: make(chan struct{})}
	defer close(run.release)
	var rebuilds atomic.Int32
	cv := tui.NewConfigView(tui.ConfigOptions{Theme: th, ConfigDir: cfgDir, HomeDir: home, RunDoctor: stubConfigDoctorOK(home, cfgDir)})
	s := tui.New(tui.Options{
		Runner: run, Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Width: 100, Height: 30,
		OnConfigReady: func(*config.Config) (tui.SessionReady, error) {
			rebuilds.Add(1)
			return tui.SessionReady{Runner: run, Status: defaultStatus()}, nil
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
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	if s.ActiveView() != tui.ViewConfig || rebuilds.Load() != 0 || !strings.Contains(s.View(), "Config > Connection") {
		t.Fatalf("Connection page did not open, or the session rebuilt during a turn (view %s, rebuilds %d):\n%s", s.ActiveView(), rebuilds.Load(), s.View())
	}
}

func TestConfigReloadRebuildFailureBlocksChat(t *testing.T) {
	th := plainTheme()
	var ran atomic.Int32
	old := countingRunner{n: &ran}
	s := tui.New(tui.Options{
		Runner: old, Status: defaultStatus(), Theme: &th, Width: 100, Height: 30,
		OnConfigReady: func(*config.Config) (tui.SessionReady, error) {
			return tui.SessionReady{}, errors.New("authority: database is locked")
		},
	})
	defer s.Close()
	_, rebuild := s.Update(tui.ConfigReloadedMsg{Config: &config.Config{}, Policy: sp.EffectivePolicy{Profile: sp.ProfileExtraStrict}})
	driveCmd(s, rebuild)
	frame := s.View()
	if !strings.Contains(frame, "error: session blocked") || !strings.Contains(frame, "error: Can't connect") || strings.Contains(frame, "Extra strict") {
		t.Fatalf("status after a failed rebuild:\n%s", frame)
	}
	if b := s.Chat().Block(); b.Kind != tui.ChatBroken || b.Cause != "authority: database is locked" {
		t.Fatalf("chat block after a failed rebuild = %+v", b)
	}
	s.Update(tui.SubmitPromptMsg{Prompt: "delete things"})
	frame = s.View()
	if ran.Load() != 0 || !strings.Contains(frame, "Can't connect: authority: database is locked") || !strings.Contains(frame, "Fix the connection to send") {
		t.Fatalf("turn ran on the old session after a failed rebuild (runs %d):\n%s", ran.Load(), frame)
	}
	s.Update(tui.SubmitPromptMsg{Prompt: "again"})
	if frame := s.View(); strings.Count(frame, "database is locked") != 1 || ran.Load() != 0 {
		t.Fatalf("blocked chat repeated its cause:\n%s", frame)
	}
}

type countingRunner struct{ n *atomic.Int32 }

func (c countingRunner) Run(context.Context, string) (agent.TurnResult, error) {
	c.n.Add(1)
	return agent.TurnResult{}, nil
}
func (countingRunner) Taint() []approval.TaintSource { return nil }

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
	if !strings.Contains(frame, "Enlarge the terminal to confirm.") || !strings.Contains(frame, "Esc cancels") {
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

func TestF1OpensHelpWhileDrafting(t *testing.T) {
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 100, Height: 30})
	sendRunes(s, "why?")
	if s.HasInline() || s.HasModal() {
		t.Fatal("? in a draft opened help")
	}
	if frame := s.View(); !strings.Contains(frame, "why?") || !strings.Contains(frame, "/help Help") {
		t.Fatalf("draft or /help hint missing:\n%s", frame)
	}
	s.Update(tea.KeyMsg{Type: tea.KeyF1})
	if !s.HasInline() || !strings.Contains(s.View(), "Keyboard shortcuts") {
		t.Fatalf("F1 did not open inline help while drafting:\n%s", s.View())
	}
	s.Update(tea.KeyMsg{Type: tea.KeyF1})
	if s.HasInline() {
		t.Fatal("F1 did not close help")
	}
}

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

func TestConfigViewDefaultRefreshResolvesEnv(t *testing.T) {
	t.Setenv("CVKE_TEST_UNSET", "")
	if err := os.Unsetenv("CVKE_TEST_UNSET"); err != nil {
		t.Fatal(err)
	}
	home, cfgDir := privateTempHome(t)
	cfg := &config.Config{
		Version: config.SchemaVersion,
		Connections: map[string]config.Connection{
			"openrouter": {Name: "OpenRouter", Provider: "openrouter", APIKey: "env://CVKE_TEST_UNSET"},
		},
		Models: config.ModelsConfig{
			Primary: config.ModelBinding{Connection: "openrouter", Model: "anthropic/claude-sonnet-4.6"},
		},
		Security: &sp.Selection{Version: sp.SchemaVersion, Profile: sp.ProfileReasonable},
		Sandbox:  config.SandboxPreferred,
	}
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}

	var calls int
	var gotVerify []bool
	th := plainTheme()
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme:     th,
		ConfigDir: cfgDir,
		HomeDir:   home,
		RunDoctor: func(ctx context.Context, verifyHelpers bool) doctor.Report {
			calls++
			gotVerify = append(gotVerify, verifyHelpers)
			return doctor.Run(ctx, doctor.Options{
				ConfigDir:   cfgDir,
				HomeDir:     home,
				OS:          "darwin",
				Arch:        "arm64",
				SkipHelpers: !verifyHelpers,
				SandboxStatus: func() sandbox.Status {
					return sandbox.Status{Available: true, Mechanism: "seatbelt", Version: "darwin 25.5.0"}
				},
				Privileges:  func() doctor.HostPrivileges { return doctor.HostPrivileges{EUID: 501} },
				SocketProbe: func(string) bool { return false },
				TCPProbe:    func(string) bool { return false },
				LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
				TrustedPath: func() []string { return []string{"/usr/bin", "/bin"} },
			})
		},
	})

	cmd := cv.RefreshCmd(false)
	if cmd == nil {
		t.Fatal("RefreshCmd(false) returned nil")
	}
	cv.Update(cmd())
	if calls != 1 || gotVerify[0] {
		t.Fatalf("RefreshCmd(false) passed verifyHelpers=%v (calls=%d), want [false]", gotVerify, calls)
	}
	frame := cv.View(100, 40)
	for _, want := range []string{
		"Checked env:// and file:// references. Press v to also run exec:// and keychain:// helpers.",
		"1 problem",
		"not set",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("ConfigView frame missing %q:\n%s", want, frame)
		}
	}

	_, focusCmd := cv.Update(tui.ViewFocusedMsg{ID: tui.ViewConfig})
	if focusCmd == nil {
		t.Fatal("ViewFocusedMsg returned nil cmd")
	}
	cv.Update(focusCmd())
	if calls != 2 || gotVerify[1] {
		t.Fatalf("ViewFocusedMsg passed verifyHelpers=%v, want false", gotVerify)
	}
}

func TestConfigViewNoteWrapsAt80Cols(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	t.Setenv("OPENROUTER_API_KEY", "sk-or-v1-config-wrap-secret-0123456789")
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	th := plainTheme()
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme:     th,
		ConfigDir: cfgDir,
		HomeDir:   home,
		RunDoctor: stubConfigDoctorOK(home, cfgDir),
	})
	s := tui.New(tui.Options{
		Status: defaultStatus(),
		Views:  map[tui.ViewID]tui.View{tui.ViewConfig: cv},
		Theme:  &th,
		Width:  80,
		Height: 24,
	})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	frame := s.View()
	assertFrameBounds(t, frame, 80, 24)
	for _, want := range []string{"exec://", "keychain://"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("80x24 Config frame clipped %q:\n%s", want, frame)
		}
	}
	flat := strings.Join(strings.Fields(frame), " ")
	wantNote := "Checked env:// and file:// references. Press v to also run exec:// and keychain:// helpers."
	if !strings.Contains(flat, wantNote) {
		t.Fatalf("80x24 Config frame missing full note %q:\n%s", wantNote, frame)
	}
}

func configFrameAt(t *testing.T, target *config.TargetConfig, th tui.Theme, w, h int) string {
	t.Helper()
	home, cfgDir := privateTempHome(t)
	cfg := writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	cfg.Target = target
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
	cv := tui.NewConfigView(tui.ConfigOptions{Theme: th, ConfigDir: cfgDir, HomeDir: home, RunDoctor: stubConfigDoctorOK(home, cfgDir)})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Width: w, Height: h})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	frame := s.View()
	assertFrameBounds(t, frame, w, h)
	return ansi.Strip(frame)
}

func TestConfigShowsMemoryOff(t *testing.T) {
	const want = "Memory Off. Enroll a target to turn it on: cvkeharness memory targets add"
	for name, th := range map[string]tui.Theme{"plain": plainTheme(), "color": colorTheme(true)} {
		for _, sz := range [][2]int{{80, 24}, {100, 30}} {
			t.Run(fmt.Sprintf("%s_%dx%d", name, sz[0], sz[1]), func(t *testing.T) {
				frame := configFrameAt(t, nil, th, sz[0], sz[1])
				if !strings.Contains(flat(frame), want) {
					t.Fatalf("Config lacks %q:\n%s", want, frame)
				}
				if strings.Contains(frame, "Target:") || strings.Contains(frame, "operational memory") {
					t.Fatalf("Config still shows the old target row or notice:\n%s", frame)
				}
			})
		}
	}
}

func TestConfigShowsMemoryOn(t *testing.T) {
	frame := configFrameAt(t, &config.TargetConfig{ID: "web-01", Environment: "staging"}, plainTheme(), 80, 24)
	if l := lineWith(frame, "Memory"); !strings.Contains(l, "On · web-01 (staging)") {
		t.Fatalf("Memory row = %q:\n%s", l, frame)
	}
	if strings.Contains(frame, "Enroll a target") {
		t.Fatalf("enrolled target still shows the enroll hint:\n%s", frame)
	}
}

func TestConfigMapsInvalidBaseURLFieldPaths(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw := `version: 2
connections:
  local:
    provider: lmstudio
    base_url: not-a-url
models:
  primary:
    connection: local
    model: llama3
`
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotReport doctor.Report
	th := plainTheme()
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme:     th,
		ConfigDir: cfgDir,
		HomeDir:   home,
		RunDoctor: func(ctx context.Context, verifyHelpers bool) doctor.Report {
			gotReport = stubConfigDoctorOK(home, cfgDir)(ctx, verifyHelpers)
			return gotReport
		},
	})
	s := tui.New(tui.Options{
		Status: defaultStatus(),
		Views:  map[tui.ViewID]tui.View{tui.ViewConfig: cv},
		Theme:  &th,
		Width:  100,
		Height: 40,
	})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})

	frame := ansi.Strip(s.View())
	assertFrameBounds(t, frame, 100, 40)
	if strings.Contains(frame, "connections.") {
		t.Fatalf("Config frame leaked internal field path:\n%s", frame)
	}
	collapsed := flat(frame)
	for _, want := range []string{
		"Config error: Base URL:",
		"error: Config file: Base URL:",
	} {
		if !strings.Contains(collapsed, want) {
			t.Fatalf("Config frame missing %q:\n%s", want, frame)
		}
	}
	foundConfigFile := false
	for _, c := range gotReport.Checks {
		if c.ID == "config.file" && c.Status == doctor.StatusProblem {
			foundConfigFile = true
		}
	}
	if !foundConfigFile {
		t.Fatalf("doctor report missing problem check with ID config.file: %+v", gotReport.Checks)
	}
}

func TestConfigAndConnectionBannerPreserveDottedValues(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "unknown connection prod.west",
			raw:  "version: 2\nconnections:\n  anthropic:\n    provider: anthropic\n    api_key: env://ANTHROPIC_API_KEY\nmodels:\n  primary:\n    connection: prod.west\n    model: claude-sonnet-4-5\n",
			want: `Primary model: unknown connection "prod.west"`,
		},
		{
			name: "unsupported provider my.gateway",
			raw:  "version: 2\nconnections:\n  local:\n    provider: my.gateway\n    api_key: env://LOCAL_API_KEY\nmodels:\n  primary:\n    connection: local\n    model: qwen.qwen3\n",
			want: `Provider: unsupported provider "my.gateway"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(config.PathIn(cfgDir), []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			th := plainTheme()
			cv := tui.NewConfigView(tui.ConfigOptions{
				Theme:     th,
				ConfigDir: cfgDir,
				HomeDir:   home,
				RunDoctor: stubConfigDoctorOK(home, cfgDir),
			})
			s := tui.New(tui.Options{
				Status: defaultStatus(),
				Views:  map[tui.ViewID]tui.View{tui.ViewConfig: cv},
				Theme:  &th,
				Width:  100,
				Height: 40,
			})
			defer s.Close()
			sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
			cfgFrame := flat(ansi.Strip(s.View()))
			if !strings.Contains(cfgFrame, tc.want) {
				t.Fatalf("Config tab lacks %q:\n%s", tc.want, ansi.Strip(s.View()))
			}
			if strings.Contains(cfgFrame, `"Config file"`) {
				t.Fatalf("Config tab rewrote quoted dotted value to Config file:\n%s", ansi.Strip(s.View()))
			}

			sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
			connFrame := flat(ansi.Strip(s.View()))
			if !strings.Contains(connFrame, tc.want) {
				t.Fatalf("Connection banner lacks %q:\n%s", tc.want, ansi.Strip(s.View()))
			}
			if strings.Contains(connFrame, `"Config file"`) {
				t.Fatalf("Connection banner rewrote quoted dotted value to Config file:\n%s", ansi.Strip(s.View()))
			}
		})
	}
}

func TestConfigDoctorPassingChecksToggle(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	t.Setenv("OPENROUTER_API_KEY", "sk-or-v1-toggle-test-0123456789")
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	th := colorTheme(true)
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme:     th,
		ConfigDir: cfgDir,
		HomeDir:   home,
		RunDoctor: func(context.Context, bool) doctor.Report {
			return doctor.Report{
				Platform: "darwin/arm64",
				Summary:  doctor.Summary{OK: 2, Warnings: 1, Problems: 1},
				Checks: []doctor.Check{
					{Group: "Config", ID: "ok.1", Name: "Config syntax", Status: doctor.StatusOK, Message: "valid"},
					{Group: "State", ID: "warn.1", Name: "Scheduler daemon", Status: doctor.StatusWarning, Message: "not running"},
					{Group: "Sandbox", ID: "prob.1", Name: "Sandbox binary", Status: doctor.StatusProblem, Message: "missing helper"},
					{Group: "Config", ID: "ok.2", Name: "Permissions", Status: doctor.StatusOK, Message: "0600"},
				},
			}
		},
	})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Width: 100, Height: 35})
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	collapsed := ansi.Strip(s.View())
	probIdx := strings.Index(collapsed, "Sandbox binary")
	warnIdx := strings.Index(collapsed, "Scheduler daemon")
	if probIdx < 0 || warnIdx < 0 || probIdx > warnIdx {
		t.Fatalf("expected problems before warnings:\n%s", collapsed)
	}
	if !strings.Contains(collapsed, "2 checks passed") || !strings.Contains(collapsed, "d to show all") {
		t.Fatalf("expected collapsed passing summary row:\n%s", collapsed)
	}
	if strings.Contains(collapsed, "Config syntax") {
		t.Fatalf("passing check should be hidden while collapsed:\n%s", collapsed)
	}

	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	expanded := ansi.Strip(s.View())
	if !strings.Contains(expanded, "Config syntax") || !strings.Contains(expanded, "Permissions") || !strings.Contains(expanded, "d to hide") {
		t.Fatalf("expected passing checks shown after pressing d:\n%s", expanded)
	}

	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	if strings.Contains(ansi.Strip(s.View()), "Config syntax") {
		t.Fatalf("expected passing checks hidden after second d:\n%s", ansi.Strip(s.View()))
	}
}
