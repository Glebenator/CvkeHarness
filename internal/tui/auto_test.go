// Tests how the TUI shows the auto profile: profile entry, reviewer model, activity lines and /approve.

package tui_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/tui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	autoDescription = "Runs project work in a sandbox without asking. A second model approves or blocks other actions and asks when unsure. Home wipes and disk erasure are always blocked."
	noSandboxNotice = "No project sandbox on this system. The reviewer checks project commands too, and approved ones run unconfined."
	reviewerHint    = "A different model family from Primary works best."
)

type autoGolden struct {
	name  string
	build func(t *testing.T, th tui.Theme, w, h int) *tui.Shell
}

func checkAutoGoldens(t *testing.T, scenarios []autoGolden) {
	t.Helper()
	for _, sc := range scenarios {
		for _, v := range []struct {
			suffix string
			th     tui.Theme
			w, h   int
		}{
			{"_80x24", colorTheme(true), 80, 24},
			{"_100x30", colorTheme(true), 100, 30},
			{"_plain_80x24", plainTheme(), 80, 24},
		} {
			t.Run(sc.name+v.suffix, func(t *testing.T) {
				s := sc.build(t, v.th, v.w, v.h)
				defer s.Close()
				frame := s.View()
				assertFrameBounds(t, frame, v.w, v.h)
				if strings.Contains(v.suffix, "plain") && strings.Contains(frame, "\x1b") {
					t.Fatalf("plain frame has an ANSI escape:\n%q", frame)
				}
				assertGolden(t, sc.name+v.suffix, ansi.Strip(frame))
			})
		}
	}
}

func openProfilePicker(t *testing.T, th tui.Theme, w, h int, noSandbox bool) *tui.Shell {
	t.Helper()
	home, cfgDir := privateTempHome(t)
	writeSampleV2Config(t, cfgDir, sp.ProfileReasonable, false)
	cv := tui.NewConfigView(tui.ConfigOptions{
		Theme: th, ConfigDir: cfgDir, HomeDir: home, RunDoctor: stubConfigDoctorOK(home, cfgDir), NoProjectSandbox: noSandbox,
	})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Width: w, Height: h})
	sendKey(s, runeKey("4"))
	sendKey(s, runeKey("p"))
	for range 3 {
		sendKey(s, keyDown)
	}
	s.View()
	return s
}

func openReviewerList(t *testing.T, th tui.Theme, w, h int) *tui.Shell {
	t.Helper()
	home, cfgDir := privateTempHome(t)
	writeReviewerConfig(t, cfgDir, config.ModelBinding{})
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value"})}, th, w, h)
	focusReviewer(s)
	return s
}

func writeReviewerConfig(t *testing.T, cfgDir string, reviewer config.ModelBinding) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Connections = map[string]config.Connection{
		"anthropic": {Name: "Anthropic", Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"},
		"spare":     {Provider: "lmstudio", BaseURL: "http://localhost:1234/v1"},
	}
	cfg.Models = config.ModelsConfig{
		Primary:  config.ModelBinding{Connection: "anthropic", Model: "claude-sonnet-4-20250514"},
		Fast:     config.ModelBinding{Connection: "spare", Model: "nova"},
		Reviewer: reviewer,
	}
	cfg.Security = &sp.Selection{Version: sp.SchemaVersion, Profile: sp.ProfileAuto, Overrides: map[string]string{"limits.timeout_seconds": "90"}}
	cfg.Scheduler.TokensPerRun = 5000
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
	saved, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	return saved
}

func focusReviewer(s *tui.Shell) {
	focusTop(s)
	for range 4 {
		sendKey(s, keyDown)
	}
}

func TestGoldenSnapshotsAutoSettings(t *testing.T) {
	checkAutoGoldens(t, []autoGolden{
		{"auto_profiles", func(t *testing.T, th tui.Theme, w, h int) *tui.Shell {
			return openProfilePicker(t, th, w, h, false)
		}},
		{"auto_profiles_no_sandbox", func(t *testing.T, th tui.Theme, w, h int) *tui.Shell {
			return openProfilePicker(t, th, w, h, true)
		}},
		{"auto_reviewer", openReviewerList},
		{"auto_reviewer_list", func(t *testing.T, th tui.Theme, w, h int) *tui.Shell {
			s := openReviewerList(t, th, w, h)
			sendKey(s, keyEnter)
			return s
		}},
	})
}

func TestAutoProfileEntry(t *testing.T) {
	for _, noSandbox := range []bool{false, true} {
		for _, size := range [][2]int{{100, 30}, {80, 24}, {60, 20}} {
			s := openProfilePicker(t, plainTheme(), size[0], size[1], noSandbox)
			frame := flat(s.View())
			if !strings.Contains(frame, "> ( ) Auto "+autoDescription) {
				t.Fatalf("%v: the Auto entry is missing or cut off:\n%s", size, s.View())
			}
			if strings.Contains(frame, "warning: "+noSandboxNotice) != noSandbox {
				t.Fatalf("%v: no project sandbox = %v is not shown correctly:\n%s", size, noSandbox, s.View())
			}
			sendKey(s, keyEnter)
			if modal := flat(strings.NewReplacer("|", " ").Replace(s.View())); !strings.Contains(modal, "From Reasonable to Auto.") || strings.Contains(modal, "No project sandbox") != noSandbox {
				t.Fatalf("%v: confirmation:\n%s", size, s.View())
			}
			s.Close()
		}
	}
}

func TestSavingReviewerLeavesOtherSettings(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
	before := writeReviewerConfig(t, cfgDir, config.ModelBinding{})
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{}, plainTheme(), 100, 30)
	r.open()
	pick := func(want config.ModelBinding, keys ...string) {
		t.Helper()
		focusReviewer(r.s)
		sendKey(r.s, keyEnter)
		for _, k := range keys {
			if k == "up" {
				sendKey(r.s, keyUp)
			} else {
				sendKey(r.s, runeKey(k))
			}
		}
		sendKey(r.s, keyEnter)
		sendKey(r.s, keyDown)
		sendKey(r.s, keyEnter)
		after, err := config.LoadFromDir(cfgDir)
		if err != nil {
			t.Fatal(err)
		}
		if after.Models.Reviewer != want {
			t.Fatalf("reviewer = %+v, want %+v\n%s", after.Models.Reviewer, want, r.frame())
		}
		after.Models.Reviewer = config.ModelBinding{}
		if !reflect.DeepEqual(after, before) {
			t.Fatalf("other settings changed:\n got %+v\nwant %+v", after, before)
		}
	}
	pick(config.ModelBinding{Connection: "anthropic", Model: "claude-opus-4-5"}, "claude-opus-4-5")
	pick(config.ModelBinding{}, slices.Repeat([]string{"up"}, len(anthropicModels)+2)...)
}

func TestReviewerRowNamesItsConnection(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeReviewerConfig(t, cfgDir, config.ModelBinding{Connection: "spare", Model: "judge"})
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value"})}, plainTheme(), 100, 30)
	focusReviewer(s)
	if l := lineWith(frameOf(s), "Reviewer model"); !strings.Contains(l, "> Reviewer model") || !strings.Contains(l, "LM Studio · judge") {
		t.Fatalf("reviewer row = %q\n%s", l, frameOf(s))
	}
	sendKey(s, keyEnter)
	if got := highlightedListRow(frameOf(s)); got != "LM Studio · judge" {
		t.Fatalf("the open list highlights %q\n%s", got, frameOf(s))
	}
}

func TestReviewerProblemsNameTheReviewer(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeRawConfig(t, cfgDir, "version: 2\nconnections:\n  anthropic:\n    provider: anthropic\n    api_key: env://ANTHROPIC_API_KEY\nmodels:\n  primary:\n    connection: anthropic\n    model: claude-sonnet-4-5\n  reviewer:\n    connection: gone\n    model: nova\n")
	_, problems, err := config.LoadForRepair(cfgDir)
	if err != nil || len(problems) == 0 {
		t.Fatalf("LoadForRepair() = %v, %v", problems, err)
	}
	if got := tui.ConnectionCause(config.ErrNoConfig); strings.Contains(got, "Reviewer") {
		t.Fatalf("unrelated cause = %q", got)
	}
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value"})}, plainTheme(), 100, 30)
	frame := flat(frameOf(s))
	if !strings.Contains(frame, "error: Reviewer model") || strings.Contains(frame, "error: Primary model") {
		t.Fatalf("problem label:\n%s", frameOf(s))
	}
	focusReviewer(s)
	sendKey(s, keyDown)
	sendKey(s, keyEnter)
	if frame := flat(frameOf(s)); !strings.Contains(frame, "Reviewer model can't be saved: connection gone isn't configured. Choose another Reviewer model, then save.") {
		t.Fatalf("save was not blocked:\n%s", frameOf(s))
	}
}

func TestAutoStatusSaysReadsAreUnconfined(t *testing.T) {
	st := defaultStatus()
	st.Sandbox = sandbox.Status{}
	for profile, want := range map[sp.Profile]string{sp.ProfileAuto: "reads run unconfined", sp.ProfileReasonable: "reads ask first"} {
		st.Profile = profile
		if bar := tui.RenderStatusBar(st, plainTheme(), 120); !strings.Contains(bar, want) {
			t.Errorf("%s: %q lacks %q", profile, bar, want)
		}
	}
}
