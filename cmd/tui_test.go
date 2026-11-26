package cmd

import (
	"io"
	"net/http/httptest"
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

func TestTUINoConfigFriendlyMessage(t *testing.T) {
	setupCmdHome(t)
	prevTTY := tuiIsTerminal
	tuiIsTerminal = func(any) bool { return true }
	t.Cleanup(func() { tuiIsTerminal = prevTTY })

	code, _, stderr := runWithStdin(t, "", "tui")
	if code == 0 {
		t.Fatal("expected non-zero exit when config is missing")
	}
	if !strings.Contains(stderr, "cvkeharness config init") {
		t.Fatalf("expected friendly message pointing at cvkeharness config init; got:\n%s", stderr)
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

	code, _, stderr := runWithStdin(t, "", "tui", "--workdir", work)
	if code != 0 {
		t.Fatalf("tui exited %d, stderr: %s", code, stderr)
	}
	for _, want := range []string{
		"[localhost · env unverified]",
		"[SANDBOX: TESTBOX]",
		"[TAINT: CLEAN]",
		"[PROFILE: reasonable]",
		"operational memory is disabled.",
		"Enter to send, Ctrl+J for newline",
	} {
		if !strings.Contains(capturedFrame, want) {
			t.Errorf("initial TUI frame missing %q:\n%s", want, capturedFrame)
		}
	}
}
