package cmd

import (
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/internal/tui"
)

func TestTUIRefusesNonTerminal(t *testing.T) {
	code, _, stderr := runWithStdin(t, "", "tui")
	if code != ExitUsage {
		t.Fatalf("non-TTY tui exit = %d, want %d; stderr: %s", code, ExitUsage, stderr)
	}
	if !strings.Contains(stderr, "interactive terminal") || !strings.Contains(stderr, "cvkeharness run") {
		t.Fatalf("expected polite non-TTY message suggesting cvkeharness run; got:\n%s", stderr)
	}
}

func TestTUINoConfigStartsOnboarding(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	t.Setenv("NO_COLOR", "1")
	prevTTY := tuiIsTerminal
	prevRun := runTUIProgram
	tuiIsTerminal = func(any) bool { return true }
	var capturedFrame string
	runTUIProgram = func(m tea.Model, _ io.Reader, _ io.Writer) error {
		shell, ok := m.(*tui.Shell)
		if !ok {
			t.Fatalf("model type = %T, want *tui.Shell", m)
		}
		shell.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
		capturedFrame = shell.View()
		return nil
	}
	t.Cleanup(func() {
		tuiIsTerminal = prevTTY
		runTUIProgram = prevRun
	})

	code, _, stderr := runWithStdin(t, "", "tui")
	if code != 0 {
		t.Fatalf("tui without config exited %d, stderr: %s", code, stderr)
	}
	for _, want := range []string{"Setup · Step 1 of 5", "Choose your model provider"} {
		if !strings.Contains(capturedFrame, want) {
			t.Fatalf("expected onboarding frame containing %q:\n%s", want, capturedFrame)
		}
	}
	if _, err := os.Stat(cfgDir); !os.IsNotExist(err) {
		t.Fatalf("onboarding wrote to %s before confirmation (stat err = %v)", cfgDir, err)
	}
}

func TestTUIInvalidFlags(t *testing.T) {
	code, _, stderr := runWithStdin(t, "", "tui", "--max-steps", "0")
	if code != ExitUsage {
		t.Fatalf("--max-steps 0 exit = %d, want %d; stderr: %s", code, ExitUsage, stderr)
	}
}

func TestTUISessionWiringAndRender(t *testing.T) {
	chat := &fakeChat{
		replies: []func(map[string]any) string{
			func(map[string]any) string { return sseText("All systems healthy.") },
		},
	}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	_, work := setupRunHome(t, srv, "")

	t.Setenv("NO_COLOR", "1")
	prevTTY := tuiIsTerminal
	prevRun := runTUIProgram
	tuiIsTerminal = func(any) bool { return true }

	var capturedFrame string
	var capturedStatus tui.StatusInfo
	runTUIProgram = func(m tea.Model, _ io.Reader, _ io.Writer) error {
		shell, ok := m.(*tui.Shell)
		if !ok {
			t.Fatalf("model type = %T, want *tui.Shell", m)
		}
		shell.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
		capturedFrame, capturedStatus = shell.View(), shell.Status()
		return nil
	}
	t.Cleanup(func() {
		tuiIsTerminal = prevTTY
		runTUIProgram = prevRun
	})

	code, _, stderr := runWithStdin(t, "", "tui", "--workdir", work)
	// M1: the TUI labels the machine exactly as "run" does.
	if capturedStatus.Target.Host != localHostName() || capturedStatus.Target.Verified {
		t.Errorf("status target = %+v, want host %q, unverified", capturedStatus.Target, localHostName())
	}
	if code != 0 {
		t.Fatalf("tui exited %d, stderr: %s", code, stderr)
	}
	for _, want := range []string{
		"env unverified]",
		"[SANDBOX: TESTBOX]",
		"[TAINT: CLEAN]",
		"[PROFILE: reasonable · ",
		"operational memory is disabled.",
		"Enter to send, Ctrl+J for newline",
	} {
		if !strings.Contains(capturedFrame, want) {
			t.Errorf("initial TUI frame missing %q:\n%s", want, capturedFrame)
		}
	}
}
