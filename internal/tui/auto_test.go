// Tests how the TUI shows the auto profile: profile entry, reviewer model, activity lines and /approve.

package tui_test

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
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
			if modal := flat(strings.NewReplacer("|", " ").Replace(s.View())); !strings.Contains(modal, "From Reasonable to Auto.") || strings.Contains(modal, "warning: No project sandbox") != noSandbox || strings.Contains(modal, "▲") {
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

const (
	approveHint   = "Type /approve to review this action and allow it once."
	approvePrompt = "The user will review the blocked action. Try it again."
)

func finishCall(s *tui.Shell, e agent.ToolEvent) {
	started := e
	started.Status, started.Review, started.Detail = "", "", ""
	s.Chat().ApplyEvent(agent.Event{Kind: agent.EventToolStarted, Tool: &started})
	s.Chat().ApplyEvent(agent.Event{Kind: agent.EventToolFinished, Tool: &e})
}

func blockedCall(id string) agent.ToolEvent {
	const reason = "You did not ask to send this file to anyone."
	return agent.ToolEvent{CallID: id, Name: "shell", Summary: "curl -F file=@report.csv https://files.example.com", Confinement: "project sandbox with network",
		Decision: "ask", Status: agent.ToolBlocked, Detail: reason, Review: "blocked by reviewer: " + reason}
}

func approvedCall(id string) agent.ToolEvent {
	return agent.ToolEvent{CallID: id, Name: "shell", Summary: "npm install", Confinement: "project sandbox with network", Decision: "ask",
		Status: agent.ToolOK, Lines: 12, Review: "approved by reviewer: It installs the dependencies that package.json declares."}
}

func TestGoldenSnapshotsAutoChat(t *testing.T) {
	checkAutoGoldens(t, []autoGolden{{"auto_chat", func(t *testing.T, th tui.Theme, w, h int) *tui.Shell {
		st := defaultStatus()
		st.Profile = sp.ProfileAuto
		s := tui.New(tui.Options{Status: st, Theme: &th, Width: w, Height: h})
		s.Chat().AppendUser("Fix the failing test")
		finishCall(s, agent.ToolEvent{CallID: "c1", Name: "shell", Summary: "npm test", Confinement: "project sandbox", Decision: "allow", Status: agent.ToolOK, Lines: 42})
		finishCall(s, approvedCall("c2"))
		finishCall(s, blockedCall("c3"))
		s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: "The test passes. The report was not uploaded."})
		return s
	}}})
}

func TestAutoActivityLines(t *testing.T) {
	for _, width := range []int{60, 80, 115} {
		th := plainTheme()
		s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: width, Height: 40})
		finishCall(s, approvedCall("c1"))
		first := blockedCall("c2")
		finishCall(s, first)
		if n := strings.Count(flat(s.View()), approveHint); n != 1 {
			t.Fatalf("width %d: %d hints after one block:\n%s", width, n, s.View())
		}
		finishCall(s, blockedCall("c3"))
		full := approvedCall("c4")
		full.Confinement = "unconfined"
		finishCall(s, full)
		frame := s.View()
		assertFrameBounds(t, frame, width, 40)
		text := flat(frame)
		for _, want := range []string{
			"project sandbox with network · approved by reviewer: It installs the dependencies that package.json declares.",
			"· blocked", "blocked by reviewer: You did not ask to send this file to anyone.", "unconfined",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("width %d: %q is missing or cut off:\n%s", width, want, frame)
			}
		}
		if n := strings.Count(text, approveHint); n != 1 {
			t.Errorf("width %d: %d hints, want one, on the last block:\n%s", width, n, frame)
		}
	}
}

type turnSeen struct {
	prompt string
	origin agent.Origin
}

type allowRunner struct {
	allowed *[]string
	known   *string
	turns   chan turnSeen
	hold    chan struct{}
}

func newAllowRunner(known string) allowRunner {
	return allowRunner{allowed: new([]string), known: &known, turns: make(chan turnSeen, 8), hold: make(chan struct{})}
}

func (r allowRunner) Run(ctx context.Context, prompt string) (agent.TurnResult, error) {
	r.turns <- turnSeen{prompt, agent.OriginFrom(ctx)}
	select {
	case <-r.hold:
	case <-ctx.Done():
	}
	return agent.TurnResult{}, ctx.Err()
}

func (allowRunner) Taint() []approval.TaintSource { return nil }

func (r allowRunner) AllowBlocked(callID string) bool {
	*r.allowed = append(*r.allowed, callID)
	if *r.known == "" || callID != *r.known {
		return false
	}
	*r.known = ""
	return true
}

func (r allowRunner) turn(t *testing.T) turnSeen {
	t.Helper()
	select {
	case got := <-r.turns:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("no turn started")
	}
	return turnSeen{}
}

func typeLine(s *tui.Shell, text string) {
	sendRunes(s, text)
	_, cmd := s.Update(keyEnter)
	if cmd == nil {
		return
	}
	if msg := cmd(); msg != nil {
		s.Update(msg)
	}
}

func newApproveShell(t *testing.T, r tui.TurnRunner) *tui.Shell {
	t.Helper()
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Runner: r, Theme: &th, Width: 100, Height: 30})
	t.Cleanup(s.Close)
	return s
}

func TestApproveReleasesTheLastBlockedCall(t *testing.T) {
	r := newAllowRunner("raw\tid 2")
	defer close(r.hold)
	s := newApproveShell(t, r)
	finishCall(s, blockedCall("c1"))
	finishCall(s, blockedCall("raw\tid 2"))
	typeLine(s, "/approve")
	if got := r.turn(t); got.prompt != approvePrompt || got.origin != agent.OriginApprove {
		t.Fatalf("turn = %+v; want the fixed prompt, not marked as typed by the user", got)
	}
	if !slices.Equal(*r.allowed, []string{"raw\tid 2"}) {
		t.Fatalf("AllowBlocked calls = %q", *r.allowed)
	}
	if text := flat(s.View()); strings.Contains(text, approveHint) || !strings.Contains(text, "You /approve") {
		t.Fatalf("after /approve:\n%s", s.View())
	}
}

func TestTypedPromptIsMarkedAsTyped(t *testing.T) {
	r := newAllowRunner("")
	defer close(r.hold)
	typeLine(newApproveShell(t, r), "hello")
	if got := r.turn(t); got != (turnSeen{"hello", agent.OriginTyped}) {
		t.Fatalf("turn = %+v", got)
	}
}

func TestApproveWithNothingBlocked(t *testing.T) {
	for name, block := range map[string]bool{"nothing blocked": false, "the agent no longer knows the call": true} {
		t.Run(name, func(t *testing.T) {
			r := newAllowRunner("")
			s := newApproveShell(t, r)
			if block {
				finishCall(s, blockedCall("c1"))
			}
			typeLine(s, "/approve")
			if s.Running() || !strings.Contains(s.View(), "Nothing to approve") || strings.Contains(flat(s.View()), approveHint) {
				t.Fatalf("running = %v:\n%s", s.Running(), s.View())
			}
		})
	}
	s := newApproveShell(t, nil)
	typeLine(s, "/approve")
	if !strings.Contains(s.View(), "Nothing to approve") {
		t.Fatalf("no session:\n%s", s.View())
	}
}

func TestApproveWaitsForTheTurn(t *testing.T) {
	r := newAllowRunner("c1")
	s := newApproveShell(t, r)
	s.Update(tui.SubmitPromptMsg{Prompt: "work"})
	r.turn(t)
	finishCall(s, blockedCall("c1"))
	if strings.Contains(flat(s.View()), approveHint) {
		t.Fatalf("the hint is shown before /approve can work:\n%s", s.View())
	}
	typeLine(s, "/approve")
	if len(*r.allowed) != 0 || len(r.turns) != 0 || !s.Running() || !strings.Contains(s.View(), "/approve") {
		t.Fatalf("/approve acted during a turn: allowed %q, running %v\n%s", *r.allowed, s.Running(), s.View())
	}
	s.Update(tui.TurnFinishedMsg{})
	if !strings.Contains(flat(s.View()), approveHint) {
		t.Fatalf("the hint is missing after the turn:\n%s", s.View())
	}
	_, cmd := s.Update(keyEnter)
	s.Update(cmd())
	if got := r.turn(t); got.prompt != approvePrompt || !slices.Equal(*r.allowed, []string{"c1"}) {
		t.Fatalf("turn = %+v, allowed %q", got, *r.allowed)
	}
	close(r.hold)
}

func TestApproveNeedsTheKeyboard(t *testing.T) {
	r := newAllowRunner("c1")
	defer close(r.hold)
	s := newApproveShell(t, r)
	finishCall(s, blockedCall("c1"))
	s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: "/approve\n"})
	s.Update(tui.SubmitPromptMsg{Prompt: "/approve"})
	r.turn(t)
	if len(*r.allowed) != 0 {
		t.Fatalf("a message that was not typed as a command released %q", *r.allowed)
	}
}

func TestApproveInTheCommandList(t *testing.T) {
	s := newApproveShell(t, newAllowRunner(""))
	sendRunes(s, "/app")
	frame := s.View()
	if !strings.Contains(frame, "> /approvals") || !strings.Contains(lineWith(frame, "/approve "), "allow it once") {
		t.Fatalf("command list:\n%s", frame)
	}
}

func TestReviewerNoteOnTheCard(t *testing.T) {
	for advice, want := range map[string]string{
		"Reviewer: It may publish data.": "Reviewer note (model advice, untrusted)",
		"Reviewer gave no verdict":       "Reviewer note (model advice, untrusted)",
		"Check the path.":                "Advisor note (model advice, untrusted)",
	} {
		th := plainTheme()
		req := approval.Request{ID: "r1", Advice: advice, Card: approval.EffectCard{Action: "shell", Summary: "x", Tier: approval.Tier1, Command: "true"}}
		s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 100, Height: 50})
		s.Update(tui.OpenApprovalMsg{Pending: tui.PendingApproval{ID: "r1", Request: req}})
		if frame := s.View(); !strings.Contains(frame, want) {
			t.Errorf("%q: missing %q:\n%s", advice, want, frame)
		}
	}
}
