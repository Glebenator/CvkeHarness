package tui_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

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
	for _, want := range []string{"Change security profile?", "Policy hash will change", "2 scheduled job(s) are pinned"} {
		if !strings.Contains(confirmFrame, want) {
			t.Fatalf("confirmation modal missing %q:\n%s", want, confirmFrame)
		}
	}

	// Cancelling must leave config.yaml unchanged.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil || loaded.Security.Profile != sp.ProfileReasonable {
		t.Fatalf("cancelled profile change mutated config: %+v (err=%v)", loaded, err)
	}

	// Confirming writes through config.SaveToDir and updates status bar.
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	sendKey(s, tea.KeyMsg{Type: tea.KeyUp})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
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
