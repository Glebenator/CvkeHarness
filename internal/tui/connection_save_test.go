// Tests the Connection page save flow, the Shell wiring around it and the Chat connection states.

package tui_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/tui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type saveRig struct {
	s       *tui.Shell
	home    string
	cfgDir  string
	got     []*config.Config
	release chan struct{}
}

func newSaveRig(t *testing.T, opts tui.ConfigOptions, shellOpts tui.Options, th tui.Theme, w, h int) *saveRig {
	t.Helper()
	r := &saveRig{home: opts.HomeDir, cfgDir: opts.ConfigDir}
	opts.Theme = th
	if opts.RunDoctor == nil {
		opts.RunDoctor = func(context.Context, bool) doctor.Report { return doctor.Report{} }
	}
	if opts.SandboxStatus == nil {
		opts.SandboxStatus = func() sandbox.Status { return sandbox.Status{Available: true, Mechanism: "seatbelt"} }
	}
	if opts.LookupEnv == nil {
		opts.LookupEnv = os.LookupEnv
	}
	if opts.Check == nil {
		opts.Check = stubCheck(false, anthropicModels)
	}
	if opts.Now == nil {
		clk := newFakeClock()
		opts.Now = func() time.Time {
			clk.Advance(time.Second)
			return clk.Now()
		}
	}
	cv := tui.NewConfigView(opts)
	if shellOpts.Views == nil {
		shellOpts.Views = map[tui.ViewID]tui.View{}
	}
	shellOpts.Views[tui.ViewConfig] = cv
	shellOpts.Theme, shellOpts.Width, shellOpts.Height = &th, w, h
	if shellOpts.Status.Target.Host == "" {
		shellOpts.Status = defaultStatus()
	}
	if shellOpts.OnConfigReady == nil {
		shellOpts.OnConfigReady = func(c *config.Config) (tui.TurnRunner, tui.StatusInfo, []string, error) {
			r.got = append(r.got, c)
			return countingRunner{n: new(atomic.Int32)}, defaultStatus(), nil, nil
		}
	}
	r.s = tui.New(shellOpts)
	t.Cleanup(r.s.Close)
	return r
}

func (r *saveRig) open() {
	sendKey(r.s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}, Alt: true})
	sendKey(r.s, runeKey("c"))
}

func (r *saveRig) frame() string { return frameOf(r.s) }

func flat(frame string) string { return strings.Join(strings.Fields(frame), " ") }

func pickPrimary(s *tui.Shell, rowsBefore int, model string) {
	focusTop(s)
	for range rowsBefore {
		sendKey(s, keyDown)
	}
	sendKey(s, keyEnter)
	sendKey(s, runeKey(model))
	sendKey(s, keyEnter)
}

func pressSave(s *tui.Shell) {
	sendKey(s, keyDown)
	sendKey(s, keyDown)
	sendKey(s, keyEnter)
}

func backups(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, config.FileName+".bak-*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestConnectionSaveWaitsWhileBusy(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
	before := readFile(t, config.PathIn(cfgDir))
	run := heldRunner{release: make(chan struct{})}
	defer close(run.release)
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{Runner: run}, colorTheme(true), 100, 30)
	r.s.Update(tui.SubmitPromptMsg{Prompt: "long task"})
	r.open()
	if r.s.ActiveView() != tui.ViewConfig || !strings.Contains(r.frame(), "Config › Connection") {
		t.Fatalf("page did not open during a turn:\n%s", r.frame())
	}
	pickPrimary(r.s, 2, "claude-opus-4-5")
	pressSave(r.s)
	frame := r.frame()
	if !strings.Contains(frame, "Waits until") {
		t.Fatalf("busy save shows no wait note:\n%s", frame)
	}
	if !strings.Contains(lineWith(frame, "Primary model"), "claude-opus-4-5") || !strings.Contains(frame, "Unsaved changes") {
		t.Fatalf("busy save lost the draft:\n%s", frame)
	}
	if got := readFile(t, config.PathIn(cfgDir)); got != before || len(backups(t, cfgDir)) != 0 || len(r.got) != 0 {
		t.Fatalf("busy save wrote something (backups %v, rebuilds %d)", backups(t, cfgDir), len(r.got))
	}
}

func TestConnectionSaveRejectedSavesNothing(t *testing.T) {
	const secret = "sk-proj-rejected-key-0123456789"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":{"message":"Incorrect API key provided"}}`)
	}))
	defer srv.Close()
	home, cfgDir := privateTempHome(t)
	writeConnConfig(t, cfgDir, config.Connection{Provider: "openai", BaseURL: srv.URL, APIKey: "env://OPENAI_API_KEY"}, "gpt-4o", "")
	before := readFile(t, config.PathIn(cfgDir))
	check := func(ctx context.Context, p connection.Provider, base, key string) connection.CheckResult {
		if p.ID == "lmstudio" {
			return stubCheck(false, nil)(ctx, p, base, key)
		}
		return connection.Check(ctx, p, base, key)
	}
	for name, th := range map[string]tui.Theme{"color": colorTheme(true), "plain": plainTheme()} {
		t.Run(name, func(t *testing.T) {
			r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, Check: check}, tui.Options{}, th, 80, 24)
			r.open()
			focusTop(r.s)
			sendKey(r.s, keyDown)
			sendKey(r.s, keyEnter)
			sendKey(r.s, keyUp)
			sendKey(r.s, runeKey(secret))
			sendKey(r.s, keyEnter)
			frame := r.frame()
			for _, want := range []string{"OpenAI API rejected the key (401 Incorrect API key provided). Not saved.", "Paste again"} {
				if !strings.Contains(flat(frame), want) {
					t.Fatalf("rejection lacks %q:\n%s", want, frame)
				}
			}
			if strings.Contains(frame, "rejected-key") || strings.Contains(frame, "0123456789") {
				t.Fatalf("rejection shows the key:\n%s", frame)
			}
			if got := readFile(t, config.PathIn(cfgDir)); got != before {
				t.Fatalf("config.yaml changed after a rejected key:\n%s", got)
			}
			if b := backups(t, cfgDir); len(b) != 0 {
				t.Fatalf("rejected save wrote backups %v", b)
			}
			if entries, err := os.ReadDir(filepath.Join(home, config.DirName, "keys")); err == nil && len(entries) != 0 {
				t.Fatalf("rejected save stored a key: %v", entries)
			}
			if len(r.got) != 0 {
				t.Fatalf("rejected save rebuilt the session")
			}
		})
	}
}

func TestConnectionSaveWritesBackupAndRebuilds(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{StartupBlock: tui.ChatBlock{Kind: tui.ChatBroken, Cause: "API key: not set"}}, colorTheme(true), 100, 30)
	if r.s.Chat().Block().Kind != tui.ChatBroken || r.s.Status().Conn != connection.Broken {
		t.Fatalf("startup block = %+v, conn = %v", r.s.Chat().Block(), r.s.Status().Conn)
	}
	r.open()
	pickPrimary(r.s, 2, "claude-opus-4-5")
	pressSave(r.s)
	if len(r.got) != 1 || r.got[0].Models.Primary.Model != "claude-opus-4-5" {
		t.Fatalf("OnConfigReady got %d configs", len(r.got))
	}
	if b := r.s.Chat().Block(); b.Kind != tui.ChatReady {
		t.Fatalf("chat block after save = %+v", b)
	}
	if r.s.Status().Conn != connection.KeyWorks || r.s.ActiveView() != tui.ViewConfig {
		t.Fatalf("conn = %v, view = %s", r.s.Status().Conn, r.s.ActiveView())
	}
	frame := r.frame()
	for _, want := range []string{"✓ Saved. Chat is ready.", "1 Go to chat", "Rewrites config.yaml; comments aren't kept. Backup: ~/", "● Key works"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("saved page lacks %q:\n%s", want, frame)
		}
	}
	if b := backups(t, cfgDir); len(b) != 1 {
		t.Fatalf("backups = %v", b)
	}
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil || loaded.Models.Primary.Model != "claude-opus-4-5" || loaded.Connections["anthropic"].APIKey != "env://ANTHROPIC_API_KEY" {
		t.Fatalf("saved config = %+v, %v", loaded, err)
	}

	sendKey(r.s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}, Alt: true})
	sendKey(r.s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}, Alt: true})
	pickPrimary(r.s, 2, "claude-haiku-4-5")
	pressSave(r.s)
	frame = r.frame()
	if strings.Contains(frame, "Rewrites config.yaml") || !strings.Contains(frame, "Backup: ~/") {
		t.Fatalf("second save repeats the rewrite note or drops the backup:\n%s", frame)
	}
	if len(r.got) != 2 {
		t.Fatalf("second save did not rebuild (got %d)", len(r.got))
	}
}

func TestConnectionSavePastedKeyGoesToKeyFile(t *testing.T) {
	const secret = "sk-ant-api03-stored-key-0123456789"
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(nil)}, tui.Options{}, plainTheme(), 80, 24)
	r.open()
	focusTop(r.s)
	sendKey(r.s, keyDown)
	sendKey(r.s, keyEnter)
	sendKey(r.s, keyUp)
	sendKey(r.s, runeKey(secret))
	sendKey(r.s, keyEnter)
	raw := readFile(t, config.PathIn(cfgDir))
	keyPath := filepath.Join(home, config.DirName, "keys", "anthropic")
	if strings.Contains(raw, secret) || !strings.Contains(raw, "file:///") || !strings.Contains(raw, "/"+config.DirName+"/keys/anthropic") {
		t.Fatalf("config.yaml after a pasted key:\n%s", raw)
	}
	if got := strings.TrimSpace(readFile(t, keyPath)); got != secret {
		t.Fatalf("key file holds %d bytes, want the pasted key", len(got))
	}
	if frame := r.frame(); strings.Contains(frame, "stored-key") || !strings.Contains(frame, "ok: Saved. Chat is ready.") {
		t.Fatalf("saved frame:\n%s", frame)
	}
}

func TestConnectionSaveKeepsOtherConnections(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	cfg := &config.Config{
		Version: config.SchemaVersion,
		Connections: map[string]config.Connection{
			"anthropic": {Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"},
			"lmstudio":  {Provider: "lmstudio", BaseURL: "http://localhost:1234/v1"},
		},
		Models: config.ModelsConfig{
			Primary: config.ModelBinding{Connection: "anthropic", Model: "claude-sonnet-4-20250514"},
			Fast:    config.ModelBinding{Connection: "lmstudio", Model: "local-model"},
		},
		Security: &sp.Selection{Version: sp.SchemaVersion, Profile: sp.ProfileReasonable},
	}
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, Check: stubCheck(true, anthropicModels)}, tui.Options{}, colorTheme(true), 100, 30)
	r.open()
	pickPrimary(r.s, 2, "claude-opus-4-5")
	pressSave(r.s)
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded.Connections["lmstudio"]; !ok || loaded.Models.Fast != (config.ModelBinding{Connection: "lmstudio", Model: "local-model"}) {
		t.Fatalf("save dropped the lmstudio fast connection: %+v / %+v", loaded.Connections, loaded.Models)
	}
	if loaded.Models.Primary != (config.ModelBinding{Connection: "anthropic", Model: "claude-opus-4-5"}) {
		t.Fatalf("primary = %+v", loaded.Models.Primary)
	}

	focusTop(r.s)
	sendKey(r.s, keyEnter)
	for range 3 {
		sendKey(r.s, keyDown)
	}
	sendKey(r.s, keyEnter)
	pickPrimary(r.s, 2, "qwen-coder")
	pressSave(r.s)
	loaded, err = config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"anthropic", "lmstudio", "lmstudio-2"} {
		if _, ok := loaded.Connections[id]; !ok {
			t.Fatalf("connection %q missing after a provider change: %+v\n%s", id, loaded.Connections, r.frame())
		}
	}
	if loaded.Models.Primary != (config.ModelBinding{Connection: "lmstudio-2", Model: "qwen-coder"}) || loaded.Models.Fast != (config.ModelBinding{Connection: "lmstudio", Model: "local-model"}) {
		t.Fatalf("models after a provider change = %+v", loaded.Models)
	}
}

func TestConnectionSaveConflictOffersReload(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{}, colorTheme(true), 100, 30)
	r.open()
	pickPrimary(r.s, 2, "claude-opus-4-5")
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "claude-haiku-4-5")
	edited := readFile(t, config.PathIn(cfgDir))
	pressSave(r.s)
	frame := r.frame()
	if !strings.Contains(frame, "config.yaml changed on disk since this page loaded.") || !strings.Contains(frame, "Reload") {
		t.Fatalf("conflict not reported:\n%s", frame)
	}
	if readFile(t, config.PathIn(cfgDir)) != edited || len(backups(t, cfgDir)) != 0 || len(r.got) != 0 {
		t.Fatal("conflicting save wrote something")
	}
	sendKey(r.s, keyEnter)
	if l := lineWith(r.frame(), "Fast model"); !strings.Contains(l, "claude-haiku-4-5") {
		t.Fatalf("Reload did not load the edited file: %q\n%s", l, r.frame())
	}
}

func TestChatSlashConnectOpensPage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block tui.ChatBlock
		input string
	}{
		{"slash connect while ready", tui.ChatBlock{}, "/connect"},
		{"slash connect while broken", tui.ChatBlock{Kind: tui.ChatBroken, Cause: "API key: not set"}, "  /connect  "},
		{"enter on empty while not connected", tui.ChatBlock{Kind: tui.ChatNotConnected}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			var ran atomic.Int32
			r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{Runner: countingRunner{n: &ran}, StartupBlock: tc.block}, colorTheme(true), 100, 30)
			sendRunes(r.s, tc.input)
			sendKey(r.s, keyEnter)
			if r.s.ActiveView() != tui.ViewConfig || !strings.Contains(r.frame(), "Config › Connection") || ran.Load() != 0 {
				t.Fatalf("page not opened (view %s, runs %d):\n%s", r.s.ActiveView(), ran.Load(), r.frame())
			}
		})
	}
	t.Run("other text is not sent while not connected", func(t *testing.T) {
		home, cfgDir := privateTempHome(t)
		var ran atomic.Int32
		r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{Runner: countingRunner{n: &ran}, StartupBlock: tui.ChatBlock{Kind: tui.ChatNotConnected}}, colorTheme(true), 100, 30)
		sendRunes(r.s, "/connectx")
		sendKey(r.s, keyEnter)
		if r.s.ActiveView() != tui.ViewChat || ran.Load() != 0 {
			t.Fatalf("view %s, runs %d", r.s.ActiveView(), ran.Load())
		}
	})
}

func TestGlobalCOpensPageFromJobs(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	th := plainTheme()
	jv := tui.NewJobsView(tui.JobsOptions{Theme: th, PollInterval: -1})
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{Views: map[tui.ViewID]tui.View{tui.ViewJobs: jv}}, th, 100, 30)
	sendKey(r.s, runeKey("3"))
	if r.s.ActiveView() != tui.ViewJobs {
		t.Fatalf("view = %s", r.s.ActiveView())
	}
	sendKey(r.s, runeKey("c"))
	if r.s.ActiveView() != tui.ViewConfig || !strings.Contains(r.frame(), "Config > Connection") {
		t.Fatalf("c on Jobs did not open the page:\n%s", r.frame())
	}
	sendKey(r.s, runeKey("1"))
	sendKey(r.s, runeKey("c"))
	if r.s.ActiveView() != tui.ViewChat {
		t.Fatalf("c on Chat switched to %s", r.s.ActiveView())
	}
}

func TestStatusBarShowsConnectionState(t *testing.T) {
	st := defaultStatus()
	st.Conn = connection.KeyWorks
	color := ansi.Strip(tui.RenderStatusBar(st, colorTheme(true), 80))
	plain := tui.RenderStatusBar(st, plainTheme(), 80)
	if !strings.Contains(color, "● Key works") || !strings.Contains(plain, "ok: Key works") {
		t.Fatalf("status bars:\n%s\n%s", color, plain)
	}
	for state, want := range map[connection.State]string{connection.Broken: "error: Can't connect", connection.SavedNotChecked: "warning: Saved, not checked", connection.NotSetUp: "Not set up"} {
		st.Conn = state
		if bar := tui.RenderStatusBar(st, plainTheme(), 80); !strings.Contains(bar, want) {
			t.Fatalf("plain status for %v = %q, want %q", state, bar, want)
		}
	}
	for _, w := range []int{60, 80, 100} {
		st.Conn = connection.SavedNotChecked
		for _, th := range []tui.Theme{colorTheme(true), plainTheme()} {
			bar := ansi.Strip(tui.RenderStatusBar(st, th, w))
			assertFrameBounds(t, bar, w, 2)
			if !strings.Contains(bar, "Saved, not checked") {
				t.Fatalf("width %d drops the connection badge:\n%s", w, bar)
			}
		}
	}
}

func TestTurnSuccessMarksWorking(t *testing.T) {
	th := plainTheme()
	var ran atomic.Int32
	st := defaultStatus()
	st.Conn = connection.NotSetUp
	s := tui.New(tui.Options{Runner: countingRunner{n: &ran}, Status: st, Theme: &th, Width: 100, Height: 30})
	defer s.Close()
	if s.Status().Conn != connection.SavedNotChecked {
		t.Fatalf("startup conn with a session = %v", s.Status().Conn)
	}
	s.Update(tui.SubmitPromptMsg{Prompt: "hi"})
	s.Update(tui.TurnFinishedMsg{Err: errors.New("provider: 500")})
	if s.Status().Conn != connection.SavedNotChecked {
		t.Fatalf("failed turn changed conn to %v", s.Status().Conn)
	}
	s.Update(tui.SubmitPromptMsg{Prompt: "hi again"})
	s.Update(tui.TurnFinishedMsg{Result: agent.TurnResult{}})
	if s.Status().Conn != connection.Working {
		t.Fatalf("conn after a successful turn = %v", s.Status().Conn)
	}
	if !strings.Contains(s.View(), "ok: Working") {
		t.Fatalf("status bar:\n%s", s.View())
	}
}

func TestChatStateGoldens(t *testing.T) {
	broken := tui.ChatBlock{Kind: tui.ChatBroken, Cause: "API key: ANTHROPIC_API_KEY isn't set in this process"}
	for _, sc := range []struct {
		name  string
		plain bool
		sizes [][2]int
		block tui.ChatBlock
	}{
		{"chat_not_connected", false, [][2]int{{80, 24}, {100, 30}}, tui.ChatBlock{Kind: tui.ChatNotConnected}},
		{"chat_broken", false, [][2]int{{80, 24}, {100, 30}}, broken},
		{"chat_not_connected_plain", true, [][2]int{{80, 24}}, tui.ChatBlock{Kind: tui.ChatNotConnected}},
	} {
		for _, sz := range sc.sizes {
			w, h := sz[0], sz[1]
			name := fmt.Sprintf("%s_%dx%d", sc.name, w, h)
			t.Run(name, func(t *testing.T) {
				th := colorTheme(true)
				if sc.plain {
					th = plainTheme()
				}
				st := defaultStatus()
				st.Model = ""
				s := tui.New(tui.Options{Status: st, StartupBlock: sc.block, Theme: &th, Width: w, Height: h})
				defer s.Close()
				if sc.block.Kind == tui.ChatBroken {
					s.Chat().AppendUser("what is the uptime of this machine?")
					s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: "This machine has been up for 29 days."})
				}
				raw := s.View()
				assertFrameBounds(t, raw, w, h)
				if sc.plain && strings.Contains(raw, "\x1b") {
					t.Fatalf("plain theme emitted ANSI escapes:\n%q", raw)
				}
				frame := ansi.Strip(raw)
				wants := []string{"Can't connect: API key: ANTHROPIC_API_KEY isn't set in this process", "Fix connection", "29 days", "Fix the connection to send"}
				if sc.block.Kind == tui.ChatNotConnected {
					wants = []string{"Not connected", "Connect a model to start chatting. Setup checks the key before saving.", "Connect a model", "Edit config.yaml instead", "Connect a model first", "Enter Connect a model"}
				}
				for _, want := range wants {
					if !strings.Contains(frame, want) {
						t.Fatalf("%s lacks %q:\n%s", name, want, frame)
					}
				}
				assertGolden(t, name, frame)
			})
		}
	}
}
