// Tests TUI startup states, session rendering, and scheduler error reporting.

package cmd

import (
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/tui"
	"github.com/glebenator/cvkeharness/scheduler"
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

func captureStartupShell(t *testing.T) *tui.Shell {
	t.Helper()
	t.Setenv("NO_COLOR", "1")
	prevTTY, prevRun := tuiIsTerminal, runTUIProgram
	t.Cleanup(func() { tuiIsTerminal, runTUIProgram = prevTTY, prevRun })
	tuiIsTerminal = func(any) bool { return true }
	var shell *tui.Shell
	runTUIProgram = func(m tea.Model, _ io.Reader, _ io.Writer) error {
		s, ok := m.(*tui.Shell)
		if !ok {
			t.Fatalf("model type = %T, want *tui.Shell", m)
		}
		s.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
		shell = s
		return nil
	}
	code, _, stderr := runWithStdin(t, "", "tui")
	if code != 0 {
		t.Fatalf("tui exited %d, stderr: %s", code, stderr)
	}
	if shell == nil {
		t.Fatal("the TUI program never started")
	}
	return shell
}

func TestTUINoConfigOpensNotConnectedChat(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	shell := captureStartupShell(t)
	frame := shell.View()
	for _, want := range []string{"Connect a model to start", "Use local Ollama, LM Studio or an API key.", "Connect a model to start chatting", "Not set up"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("startup frame lacks %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "wizard") || shell.Chat().Block().Kind != tui.ChatNotConnected {
		t.Fatalf("startup block = %+v:\n%s", shell.Chat().Block(), frame)
	}
	if _, err := os.Stat(cfgDir); !os.IsNotExist(err) {
		t.Fatalf("startup wrote to %s (stat err = %v)", cfgDir, err)
	}
}

func TestTUIBrokenConfigOpensChat(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, config.FileName), []byte("version: 2\nconnections:\n  a:\n    provider: anthropic\nmodels:\n  primary:\n    connection: a\n    model: m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	shell := captureStartupShell(t)
	frame := shell.View()
	if b := shell.Chat().Block(); b.Kind != tui.ChatBroken || !strings.Contains(b.Cause, "API key") || strings.Contains(b.Cause, "connections.") {
		t.Fatalf("startup block = %+v", b)
	}
	for _, want := range []string{"Can't connect: API key", "Fix connection", "Fix the connection to send", "error: Can't connect"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("startup frame lacks %q:\n%s", want, frame)
		}
	}
}

func TestStartupForeignDBDoesNotExit(t *testing.T) {
	srv := httptest.NewServer(&fakeChat{})
	t.Cleanup(srv.Close)
	setupRunHome(t, srv, "")
	foreign := &state.ForeignDatabaseError{Path: "/tmp/old-state.db"}
	prevOpen := openTUISessionForConfig
	t.Cleanup(func() { openTUISessionForConfig = prevOpen })
	openTUISessionForConfig = func(context.Context, *config.Config, tuiOptions, agent.Observer, approval.Broker) (*session, tui.StatusInfo, error) {
		return nil, tui.StatusInfo{}, foreign
	}
	shell := captureStartupShell(t)
	if b := shell.Chat().Block(); b.Kind != tui.ChatBroken || !strings.Contains(b.Cause, "was not created by CvkeHarness v2") {
		t.Fatalf("startup block = %+v", b)
	}
	if frame := shell.View(); !strings.Contains(frame, "Can't connect:") || !strings.Contains(frame, "old-state.db") {
		t.Fatalf("chat frame:\n%s", frame)
	}
	shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
	if frame := shell.View(); !strings.Contains(frame, "was not created by CvkeHarness v2") {
		t.Fatalf("Jobs frame lacks the foreign database cause:\n%s", frame)
	}
}

func TestStartupForeignDBInJobsOnlyOpenBlocksChat(t *testing.T) {
	setupCmdHome(t)
	foreign := &state.ForeignDatabaseError{Path: "/tmp/old-state.db"}
	prevJobs := openTUIJobsStore
	t.Cleanup(func() { openTUIJobsStore = prevJobs })
	openTUIJobsStore = func(context.Context) (*state.Store, *scheduler.Store, error) { return nil, nil, foreign }
	shell := captureStartupShell(t)
	if b := shell.Chat().Block(); b.Kind != tui.ChatBroken || !strings.Contains(b.Cause, "was not created by CvkeHarness v2") {
		t.Fatalf("startup block = %+v", b)
	}
	if frame := shell.View(); !strings.Contains(frame, "Can't connect:") || !strings.Contains(frame, "old-state.db") {
		t.Fatalf("chat frame:\n%s", frame)
	}
	shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
	if frame := shell.View(); !strings.Contains(frame, "was not created by CvkeHarness v2") {
		t.Fatalf("Jobs frame lacks the foreign database cause:\n%s", frame)
	}
}

func pumpShell(t *testing.T, shell *tui.Shell, cmd tea.Cmd) {
	t.Helper()
	pumpShellDepth(shell, cmd, 2)
}

func pumpShellDepth(shell *tui.Shell, cmd tea.Cmd, depth int) {
	if cmd == nil || depth == 0 {
		return
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	select {
	case msg := <-done:
		if batch, ok := msg.(tea.BatchMsg); ok {
			for _, sub := range batch {
				pumpShellDepth(shell, sub, depth)
			}
		} else if msg != nil {
			_, next := shell.Update(msg)
			pumpShellDepth(shell, next, depth-1)
		}
	case <-time.After(5 * time.Second):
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
		shell.Update(tea.WindowSizeMsg{Width: 140, Height: 30})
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
		"environment not set",
		"Sandbox: on",
		"On · Testbox",
		"Profile: Reasonable",
		"Ask something... (/ for commands)",
	} {
		if !strings.Contains(capturedFrame, want) {
			t.Errorf("initial TUI frame missing %q:\n%s", want, capturedFrame)
		}
	}
	if strings.Contains(capturedFrame, "tainted") {
		t.Errorf("clean session should not show taint chip:\n%s", capturedFrame)
	}
	if strings.Contains(capturedFrame, "operational memory") {
		t.Errorf("initial TUI frame shows the memory notice:\n%s", capturedFrame)
	}
}

func TestTUIReportsSchedulerStartupFailure(t *testing.T) {
	for _, configured := range []bool{false, true} {
		name := "not_connected"
		if configured {
			name = "configured"
		}
		t.Run(name, func(t *testing.T) {
			var dir string
			wantChat := "Connect a model to start"
			if configured {
				srv := httptest.NewServer(&fakeChat{})
				t.Cleanup(srv.Close)
				home, _ := setupRunHome(t, srv, "")
				dir = filepath.Join(home, ".cvkeharness")
				wantChat = "Ask something... (/ for commands)"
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
	t.Setenv(tuiNoHostProbesEnv, "1")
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
		_, rebuild := shell.Update(tui.ConfigReloadedMsg{Config: cfg})
		pumpShell(t, shell, rebuild)
		shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
		if frame := shell.View(); !strings.Contains(frame, "Scheduler unavailable") || !strings.Contains(frame, "newer than this binary") {
			t.Fatalf("Jobs after failed scheduler reload:\n%s", frame)
		}
		setVersion(originalVersion)
		_, rebuild = shell.Update(tui.ConfigReloadedMsg{Config: cfg})
		pumpShell(t, shell, rebuild)
		if frame := shell.View(); strings.Contains(frame, "Scheduler unavailable") {
			t.Fatalf("Jobs retained the previous scheduler error:\n%s", frame)
		}
		return nil
	}
	if code, _, stderr := runWithStdin(t, "", "tui", "--workdir", work); code != 0 {
		t.Fatalf("tui exited %d: %s", code, stderr)
	}
}

func TestTUIHostProbesHookNeedsOne(t *testing.T) {
	for val, want := range map[string]bool{"": false, "0": false, "true": false, "1": true} {
		t.Setenv(tuiNoHostProbesEnv, val)
		if got := tuiNoHostProbes(); got != want {
			t.Fatalf("%s=%q: tuiNoHostProbes() = %v, want %v", tuiNoHostProbesEnv, val, got, want)
		}
	}
}

func TestTUIHostProbesHookSkipsProbes(t *testing.T) {
	setupCmdHome(t)
	t.Setenv("NO_COLOR", "1")
	t.Setenv(tuiNoHostProbesEnv, "1")
	prevTTY, prevRun := tuiIsTerminal, runTUIProgram
	t.Cleanup(func() { tuiIsTerminal, runTUIProgram = prevTTY, prevRun })
	tuiIsTerminal = func(any) bool { return true }
	var configFrame, providersFrame string
	runTUIProgram = func(m tea.Model, _ io.Reader, _ io.Writer) error {
		shell := m.(*tui.Shell)
		shell.Update(tea.WindowSizeMsg{Width: 120, Height: 200})
		_, cmd := shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
		pumpShell(t, shell, cmd)
		_, _ = shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
		configFrame = shell.View()
		_, cmd = shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
		pumpShell(t, shell, cmd)
		providersFrame = shell.View()
		return nil
	}
	if code, _, stderr := runWithStdin(t, "", "tui"); code != 0 {
		t.Fatalf("tui exited %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(configFrame, "Doctor (") || !strings.Contains(configFrame, "Sandbox mode") || strings.Contains(configFrame, "Container TCP API") {
		t.Fatalf("Config doctor with host probes off:\n%s", configFrame)
	}
	row := ""
	for _, l := range strings.Split(providersFrame, "\n") {
		if strings.Contains(l, "LM Studio") {
			row = l
		}
	}
	if row == "" || strings.Contains(row, "Not reachable") || strings.Contains(row, "Running on port") {
		t.Fatalf("LM Studio row with host probes off = %q:\n%s", row, providersFrame)
	}
}

func TestSupersededRebuildKeepsJobsStoreOpen(t *testing.T) {
	srv := httptest.NewServer(&fakeChat{})
	t.Cleanup(srv.Close)
	_, work := setupRunHome(t, srv, "")
	t.Setenv(tuiNoHostProbesEnv, "1")
	prevOpen, prevTTY, prevRun := openTUISessionForConfig, tuiIsTerminal, runTUIProgram
	t.Cleanup(func() { openTUISessionForConfig, tuiIsTerminal, runTUIProgram = prevOpen, prevTTY, prevRun })
	var calls atomic.Int32
	openTUISessionForConfig = func(ctx context.Context, cfg *config.Config, o tuiOptions, obs agent.Observer, broker approval.Broker) (*session, tui.StatusInfo, error) {
		if calls.Add(1) == 3 {
			return nil, tui.StatusInfo{}, errors.New("authority: database is locked")
		}
		return prevOpen(ctx, cfg, o, obs, broker)
	}
	tuiIsTerminal = func(any) bool { return true }
	runTUIProgram = func(m tea.Model, _ io.Reader, _ io.Writer) error {
		shell := m.(*tui.Shell)
		shell.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		_, first := shell.Update(tui.ConfigReloadedMsg{Config: cfg})
		_, second := shell.Update(tui.ConfigReloadedMsg{Config: cfg})
		pumpShell(t, shell, first)
		pumpShell(t, shell, second)
		if calls.Load() != 3 || shell.Chat().Block().Kind != tui.ChatBroken {
			t.Fatalf("rebuilds = %d, chat block = %+v", calls.Load(), shell.Chat().Block())
		}
		_, focus := shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
		pumpShell(t, shell, focus)
		if frame := shell.View(); strings.Contains(frame, "Load error") || !strings.Contains(frame, "No scheduled jobs") {
			t.Fatalf("Jobs after a superseded rebuild:\n%s", frame)
		}
		return nil
	}
	if code, _, stderr := runWithStdin(t, "", "tui", "--workdir", work); code != 0 {
		t.Fatalf("tui exited %d: %s", code, stderr)
	}
}

func runAllCmds(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	if batch, ok := cmd().(tea.BatchMsg); ok {
		for _, sub := range batch {
			runAllCmds(sub)
		}
	}
}

func TestTUIShutdownDisposesLateRebuild(t *testing.T) {
	srv := httptest.NewServer(&fakeChat{})
	t.Cleanup(srv.Close)
	_, work := setupRunHome(t, srv, "")
	t.Setenv(tuiNoHostProbesEnv, "1")
	prevOpen, prevTTY, prevRun := openTUISessionForConfig, tuiIsTerminal, runTUIProgram
	t.Cleanup(func() { openTUISessionForConfig, tuiIsTerminal, runTUIProgram = prevOpen, prevTTY, prevRun })
	var calls atomic.Int32
	var candidate atomic.Pointer[session]
	entered := make(chan struct{})
	openTUISessionForConfig = func(ctx context.Context, cfg *config.Config, o tuiOptions, obs agent.Observer, broker approval.Broker) (*session, tui.StatusInfo, error) {
		if calls.Add(1) == 1 {
			return prevOpen(ctx, cfg, o, obs, broker)
		}
		close(entered)
		<-ctx.Done()
		s, st, err := prevOpen(context.WithoutCancel(ctx), cfg, o, obs, broker)
		candidate.Store(s)
		return s, st, err
	}
	built := make(chan struct{})
	tuiIsTerminal = func(any) bool { return true }
	runTUIProgram = func(m tea.Model, _ io.Reader, _ io.Writer) error {
		shell := m.(*tui.Shell)
		shell.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		_, rebuild := shell.Update(tui.ConfigReloadedMsg{Config: cfg})
		go func() {
			defer close(built)
			runAllCmds(rebuild)
		}()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Error("the rebuild never started")
		}
		return nil
	}
	if code, _, stderr := runWithStdin(t, "", "tui", "--workdir", work); code != 0 {
		t.Fatalf("tui exited %d: %s", code, stderr)
	}
	select {
	case <-built:
	case <-time.After(5 * time.Second):
		t.Fatal("a rebuild outlived the TUI shutdown")
	}
	late := candidate.Load()
	if late == nil {
		t.Fatal("the late rebuild never produced a candidate")
	}
	if _, err := late.store.Exec(context.Background(), `SELECT 1`); err == nil {
		t.Fatal("the late candidate's state store is still open after shutdown")
	}
}

func TestTUIRefreshRebuildsOnlyAfterAHandEdit(t *testing.T) {
	srv := httptest.NewServer(&fakeChat{})
	t.Cleanup(srv.Close)
	_, work := setupRunHome(t, srv, "")
	t.Setenv(tuiNoHostProbesEnv, "1")
	prevOpen, prevTTY, prevRun := openTUISessionForConfig, tuiIsTerminal, runTUIProgram
	t.Cleanup(func() { openTUISessionForConfig, tuiIsTerminal, runTUIProgram = prevOpen, prevTTY, prevRun })
	var calls atomic.Int32
	openTUISessionForConfig = func(ctx context.Context, cfg *config.Config, o tuiOptions, obs agent.Observer, broker approval.Broker) (*session, tui.StatusInfo, error) {
		calls.Add(1)
		return prevOpen(ctx, cfg, o, obs, broker)
	}
	tuiIsTerminal = func(any) bool { return true }
	runTUIProgram = func(m tea.Model, _ io.Reader, _ io.Writer) error {
		shell := m.(*tui.Shell)
		shell.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
		press := func(k tea.KeyMsg) {
			_, cmd := shell.Update(k)
			pumpShellDepth(shell, cmd, 5)
		}
		press(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}, Alt: true})
		press(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
		if n := calls.Load(); n != 1 {
			t.Fatalf("r with config.yaml unchanged opened %d session(s), want only the startup one", n)
		}
		dir, err := config.Dir()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(config.PathIn(dir))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(config.PathIn(dir), []byte(strings.Replace(string(raw), "model: test-model", "model: edited-model", 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		press(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
		if n := calls.Load(); n != 2 || shell.Chat().Block().Kind != tui.ChatReady || shell.Status().Model != "edited-model" {
			t.Fatalf("r after a hand edit: sessions %d, chat %+v, model %q", n, shell.Chat().Block(), shell.Status().Model)
		}
		return nil
	}
	if code, _, stderr := runWithStdin(t, "", "tui", "--workdir", work); code != 0 {
		t.Fatalf("tui exited %d: %s", code, stderr)
	}
}
