// Tests TUI startup, onboarding, session rendering, and scheduler error reporting.

package cmd

import (
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/tui"
	"github.com/glebenator/cvkeharness/state"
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

func TestTUIReportsSchedulerStartupFailure(t *testing.T) {
	for _, configured := range []bool{false, true} {
		name := "onboarding"
		if configured {
			name = "configured"
		}
		t.Run(name, func(t *testing.T) {
			var dir string
			wantChat := "Choose your model provider"
			if configured {
				srv := httptest.NewServer(&fakeChat{})
				t.Cleanup(srv.Close)
				home, _ := setupRunHome(t, srv, "")
				dir = filepath.Join(home, ".cvkeharness")
				wantChat = "Enter to send"
			} else {
				_, dir = setupCmdHome(t)
			}
			db, err := state.Open(filepath.Join(dir, "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = db.Exec(t.Context(), `CREATE TABLE scheduler_jobs (broken TEXT)`)
			db.Close()
			if err != nil {
				t.Fatal(err)
			}
			prevTTY, prevRun := tuiIsTerminal, runTUIProgram
			t.Cleanup(func() { tuiIsTerminal, runTUIProgram = prevTTY, prevRun })
			tuiIsTerminal = func(any) bool { return true }
			runTUIProgram = func(model tea.Model, _ io.Reader, _ io.Writer) error {
				shell := model.(*tui.Shell)
				shell.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
				shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
				frame := shell.View()
				if !strings.Contains(frame, "Scheduler unavailable") || !strings.Contains(frame, "scheduler_jobs") || strings.Contains(frame, "No scheduled jobs") {
					t.Fatalf("Jobs frame:\n%s", frame)
				}
				shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}})
				if !strings.Contains(shell.View(), wantChat) {
					t.Fatalf("Chat unavailable:\n%s", shell.View())
				}
				return nil
			}
			if code, _, stderr := runWithStdin(t, "", "tui"); code != 0 {
				t.Fatalf("exit %d: %s", code, stderr)
			}
		})
	}
}

func TestTUIReportsSchedulerFailureAfterReload(t *testing.T) {
	srv := httptest.NewServer(&fakeChat{})
	t.Cleanup(srv.Close)
	home, work := setupRunHome(t, srv, "")
	prevTTY, prevRun := tuiIsTerminal, runTUIProgram
	t.Cleanup(func() { tuiIsTerminal, runTUIProgram = prevTTY, prevRun })
	tuiIsTerminal = func(any) bool { return true }
	runTUIProgram = func(model tea.Model, _ io.Reader, _ io.Writer) error {
		shell := model.(*tui.Shell)
		shell.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		store, err := state.Open(filepath.Join(home, config.DirName, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		var originalVersion int
		if err := store.QueryRow(t.Context(), `SELECT version FROM schema_migrations WHERE domain = 'scheduler'`).Scan(&originalVersion); err != nil {
			t.Fatal(err)
		}
		setVersion := func(v int) {
			t.Helper()
			if _, err := store.Exec(t.Context(), `UPDATE schema_migrations SET version = ? WHERE domain = 'scheduler'`, v); err != nil {
				t.Fatal(err)
			}
		}
		setVersion(originalVersion + 1)
		shell.Update(tui.ConfigReloadedMsg{Config: cfg})
		shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
		if frame := shell.View(); !strings.Contains(frame, "Scheduler unavailable") || !strings.Contains(frame, "newer than this binary") {
			t.Fatalf("Jobs after failed scheduler reload:\n%s", frame)
		}
		setVersion(originalVersion)
		shell.Update(tui.ConfigReloadedMsg{Config: cfg})
		if frame := shell.View(); strings.Contains(frame, "Scheduler unavailable") {
			t.Fatalf("Jobs retained the previous scheduler error:\n%s", frame)
		}
		return nil
	}
	if code, _, stderr := runWithStdin(t, "", "tui", "--workdir", work); code != 0 {
		t.Fatalf("tui exited %d: %s", code, stderr)
	}
}
