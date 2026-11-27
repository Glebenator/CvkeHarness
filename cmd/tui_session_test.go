package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/tui"
	"github.com/glebenator/cvkeharness/memory"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

// fakePurge is a tool whose only effect is a file delete: allowed under
// less_strict with filesystem.delete: allow (and, not being a verified
// read, still put to the operator), denied under extra_strict.
type fakePurge struct {
	mu   sync.Mutex
	runs int
}

func (*fakePurge) Name() string            { return "purge_demo" }
func (*fakePurge) Description() string     { return "Delete the demo file." }
func (*fakePurge) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (*fakePurge) Effects(json.RawMessage) ([]sp.Effect, error) {
	return []sp.Effect{{Setting: sp.SettingFileDelete, Target: "demo.txt"}}, nil
}
func (f *fakePurge) Run(context.Context, json.RawMessage) (tools.Result, error) {
	f.mu.Lock()
	f.runs++
	f.mu.Unlock()
	return tools.Result{Output: "deleted"}, nil
}
func (f *fakePurge) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runs
}

// pumpTurn submits prompt and feeds the shell every message its commands
// produce until the turn finishes. A non-empty confirm is typed (and
// entered) once when an approval card asks for it.
func pumpTurn(t *testing.T, shell *tui.Shell, prompt, confirm string) {
	t.Helper()
	msgs := make(chan tea.Msg, 256)
	var run func(tea.Cmd)
	run = func(c tea.Cmd) {
		if c != nil {
			go func() { msgs <- c() }()
		}
	}
	_, cmd := shell.Update(tui.SubmitPromptMsg{Prompt: prompt})
	run(cmd)
	deadline := time.After(time.Minute)
	for {
		select {
		case m := <-msgs:
			switch m := m.(type) {
			case nil:
			case tea.BatchMsg:
				for _, c := range m {
					run(c)
				}
			default:
				_, next := shell.Update(m)
				if _, done := m.(tui.TurnFinishedMsg); done {
					return
				}
				run(next)
				if confirm != "" && strings.Contains(shell.View(), "Type to confirm: "+confirm) {
					time.Sleep(tui.DefaultInputGuard + 100*time.Millisecond) // the card ignores keys this long
					for _, r := range confirm {                              // typed, not pasted
						_, typed := shell.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
						run(typed)
					}
					_, entered := shell.Update(tea.KeyMsg{Type: tea.KeyEnter})
					run(entered)
					confirm = ""
				}
			}
		case <-deadline:
			t.Fatalf("turn did not finish:\n%s", shell.View())
		}
	}
}

// TestTUIProfileChangeIsEnforcedNextTurn is C4/QC1 end to end: after the
// profile changes from less_strict + filesystem.delete: allow to
// extra_strict, the live session denies outright the delete the old policy
// allowed (once the operator approved it: an allow is not an approval), and
// the status bar shows the live Authority's profile and hash.
func TestTUIProfileChangeIsEnforcedNextTurn(t *testing.T) {
	chat := &fakeChat{}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	home, work := setupRunHome(t, srv, "")
	cfgDir := filepath.Join(home, config.DirName)
	cfg, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Security.ApplyProfile(sp.ProfileLessStrict); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Security.SetOverride(sp.SettingFileDelete, "allow"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
	purge := &fakePurge{}
	withExtraTools(t, purge)
	var told string
	chat.replies = []func(map[string]any) string{
		func(map[string]any) string { return sseToolCall("c1", "purge_demo", `{}`) },
		func(map[string]any) string { return sseText("first done") },
		func(map[string]any) string { return sseToolCall("c2", "purge_demo", `{}`) },
		func(body map[string]any) string { told = lastToolContent(body); return sseText("second done") },
	}

	t.Setenv("NO_COLOR", "1")
	prevTTY, prevRun := tuiIsTerminal, runTUIProgram
	tuiIsTerminal = func(any) bool { return true }
	t.Cleanup(func() { tuiIsTerminal, runTUIProgram = prevTTY, prevRun })
	runTUIProgram = func(m tea.Model, _ io.Reader, _ io.Writer) error {
		shell := m.(*tui.Shell)
		shell.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
		if st := shell.Status(); st.Profile != sp.ProfileLessStrict {
			t.Fatalf("initial status profile = %s", st.Profile)
		}
		pumpTurn(t, shell, "purge it", "demo.txt")
		if purge.count() != 1 {
			t.Fatalf("old policy should allow the approved delete: runs = %d", purge.count())
		}

		next, err := config.LoadFromDir(cfgDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := next.Security.ApplyProfile(sp.ProfileExtraStrict); err != nil {
			t.Fatal(err)
		}
		if err := next.SaveToDir(cfgDir); err != nil {
			t.Fatal(err)
		}
		pol, err := next.EffectiveSecurity()
		if err != nil {
			t.Fatal(err)
		}
		shell.Update(tui.ConfigReloadedMsg{Config: next, Policy: pol})
		if st := shell.Status(); st.Profile != sp.ProfileExtraStrict || st.PolicyHash != pol.Hash || st.Blocked {
			t.Fatalf("status after reload = %+v, want extra_strict %s", st, pol.Hash)
		}

		pumpTurn(t, shell, "purge it again", "")
		if purge.count() != 1 {
			t.Fatalf("new policy did not deny the delete: runs = %d", purge.count())
		}
		if !strings.Contains(told, "denied by the security policy") {
			t.Fatalf("model was told %q, want a policy denial", told)
		}
		return nil
	}
	if code, _, stderr := runWithStdin(t, "", "tui", "--workdir", work); code != 0 {
		t.Fatalf("tui exited %d: %s", code, stderr)
	}
}

// TestSessionTargetVerifiedOnlyWhenEnrolled is M1: the session target is
// verified exactly when the configured target is enrolled with that ID and
// environment and its record's MAC verifies.
func TestSessionTargetVerifiedOnlyWhenEnrolled(t *testing.T) {
	chat := &fakeChat{}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	home, work := setupRunHome(t, srv, "target: {id: lab, environment: staging}\n")
	ctx := t.Context()
	open := func() bool {
		t.Helper()
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		s, err := openAgentSession(ctx, cfg, sessionOptions{workDir: work, maxSteps: 1, broker: approval.NewDeferredBroker()})
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		if s.target.Host != localHostName() {
			t.Fatalf("host = %q, want %q", s.target.Host, localHostName())
		}
		return s.target.Verified
	}
	if open() {
		t.Fatal("unenrolled target reported verified")
	}

	dbPath := filepath.Join(home, config.DirName, "state.db")
	db, err := state.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := config.DefaultConfig().EffectiveSecurity()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := authority.New(ctx, db, authority.Options{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	mem, err := memory.New(ctx, db, auth, memory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := mem.AddTarget(ctx, memory.Target{ID: "lab", Environment: "prod", Label: "Lab"}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if open() {
		t.Fatal("target enrolled in another environment reported verified")
	}

	db, err = state.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE memory_targets SET environment = 'staging' WHERE id = 'lab'`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if open() {
		t.Fatal("target whose record MAC no longer verifies reported verified")
	}

	db, err = state.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `DELETE FROM memory_targets`); err != nil {
		t.Fatal(err)
	}
	if auth, err = authority.New(ctx, db, authority.Options{Policy: policy}); err != nil {
		t.Fatal(err)
	}
	if mem, err = memory.New(ctx, db, auth, memory.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := mem.AddTarget(ctx, memory.Target{ID: "lab", Environment: "staging", Label: "Lab"}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if !open() {
		t.Fatal("enrolled, MAC-verified target reported unverified")
	}
}
