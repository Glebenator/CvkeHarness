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
	"regexp"
	"runtime"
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
	"github.com/glebenator/cvkeharness/provider"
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
		shellOpts.OnConfigReady = func(c *config.Config) (tui.SessionReady, error) {
			r.got = append(r.got, c)
			return tui.SessionReady{Runner: countingRunner{n: new(atomic.Int32)}, Status: defaultStatus()}, nil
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

func selectLMStudio(s *tui.Shell) {
	focusTop(s)
	sendKey(s, keyEnter)
	for range connection.Providers() {
		sendKey(s, keyUp)
	}
	for _, provider := range connection.Providers() {
		if provider.ID == "lmstudio" {
			break
		}
		sendKey(s, keyDown)
	}
	sendKey(s, keyEnter)
}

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
	for _, want := range []string{"✓ Saved. Chat is ready.", "1 Go to chat", "Rewrites config.yaml; comments aren't kept. Backup: " + filepath.FromSlash("~/"), "● Key works"} {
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
	if strings.Contains(frame, "Rewrites config.yaml") || !strings.Contains(frame, "Backup: "+filepath.FromSlash("~/")) {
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
	names := keyFiles(t, home)
	if len(names) != 1 || !regexp.MustCompile(`^anthropic-\d{8}-\d{6}$`).MatchString(names[0]) {
		t.Fatalf("key files = %v, want one fresh anthropic-<UTC> file", names)
	}
	keyPath := filepath.Join(home, config.DirName, "keys", names[0])
	if strings.Contains(raw, secret) || !strings.Contains(raw, "file:///") || !strings.Contains(raw, "/"+config.DirName+"/keys/"+names[0]) {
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

	selectLMStudio(r.s)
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
				flatFrame := flat(frame)
				wants := []string{"Can't connect: API key: ANTHROPIC_API_KEY isn't set in this process", "Fix connection", "29 days", "Fix the connection to send"}
				if sc.block.Kind == tui.ChatNotConnected {
					wants = []string{"Connect a model to start", "Use local Ollama, LM Studio or an API key.", "Connect a model", "Edit config.yaml", "Connect a model to start chatting", "Enter Connect a model"}
				}
				for _, want := range wants {
					if !strings.Contains(flatFrame, want) {
						t.Fatalf("%s lacks %q:\n%s", name, want, frame)
					}
				}
				assertGolden(t, name, frame)
			})
		}
	}
}

func msgsOf(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Msg
		for _, c := range batch {
			out = append(out, msgsOf(c)...)
		}
		return out
	}
	if msg == nil {
		return nil
	}
	return []tea.Msg{msg}
}

func keyFiles(t *testing.T, home string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(home, config.DirName, "keys"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func pasteKeyAndSave(s *tui.Shell, ups int, key string) {
	focusTop(s)
	sendKey(s, keyDown)
	sendKey(s, keyEnter)
	for range ups {
		sendKey(s, keyUp)
	}
	sendKey(s, runeKey(key))
	sendKey(s, keyEnter)
}

func resolveRef(t *testing.T, ref config.SecretRef) string {
	t.Helper()
	v, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), ref)
	if err != nil {
		t.Fatalf("resolve %q: %v", ref, err)
	}
	return v
}

func TestConnectionSaveLateConflictKeepsActiveKey(t *testing.T) {
	const oldKey, newKey = "sk-ant-api03-old-active-0123456789", "sk-ant-api03-new-pasted-0123456789"
	home, cfgDir := privateTempHome(t)
	oldRef, oldName, err := connection.StoreNewKey(home, "anthropic", "anthropic", oldKey, oldKeyTime)
	if err != nil {
		t.Fatal(err)
	}
	writeAnthropicConfig(t, cfgDir, oldRef, "")
	var external string
	defer tui.WrapConnectionSave(func() {
		writeAnthropicConfig(t, cfgDir, oldRef, "claude-haiku-4-5")
		external = readFile(t, config.PathIn(cfgDir))
	}, nil)()
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(nil)}, tui.Options{}, plainTheme(), 100, 30)
	r.open()
	pasteKeyAndSave(r.s, 2, newKey)
	if frame := r.frame(); !strings.Contains(frame, "config.yaml changed on disk since this page loaded.") {
		t.Fatalf("late conflict not reported:\n%s", frame)
	}
	if external == "" || readFile(t, config.PathIn(cfgDir)) != external {
		t.Fatal("the external edit did not survive")
	}
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if ref := loaded.Connections["anthropic"].APIKey; ref != oldRef || resolveRef(t, ref) != oldKey {
		t.Fatalf("on-disk ref = %q, want the old key at %q", ref, oldRef)
	}
	if names := keyFiles(t, home); len(names) != 1 || names[0] != oldName {
		t.Fatalf("key files after a late conflict = %v, want only the old key", names)
	}
	if len(r.got) != 0 {
		t.Fatal("a conflicting save rebuilt the session")
	}
}

func TestConnectionSaveNextHashIsCommittedBytes(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
	var external string
	defer tui.WrapConnectionSave(nil, func() {
		if external == "" {
			writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "claude-haiku-4-5")
			external = readFile(t, config.PathIn(cfgDir))
		}
	})()
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{}, colorTheme(true), 100, 30)
	r.open()
	pickPrimary(r.s, 2, "claude-opus-4-5")
	pressSave(r.s)
	if !strings.Contains(r.frame(), "Saved. Chat is ready.") || external == "" {
		t.Fatalf("first save did not finish:\n%s", r.frame())
	}
	pickPrimary(r.s, 2, "claude-sonnet-4-5")
	pressSave(r.s)
	if frame := r.frame(); !strings.Contains(frame, "config.yaml changed on disk since this page loaded.") {
		t.Fatalf("the next save overwrote an external edit:\n%s", frame)
	}
	if readFile(t, config.PathIn(cfgDir)) != external {
		t.Fatal("the external edit did not survive the next save")
	}
}

var oldKeyTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func TestConnectionSaveKeepsOldKeyFiles(t *testing.T) {
	const oldKey, newKey = "sk-ant-api03-old-active-0123456789", "sk-ant-api03-new-pasted-0123456789"
	for _, c := range []struct {
		name       string
		caseTwin   bool
		restoreOld bool
	}{
		{name: "replaced key"},
		{name: "another connection names the file in another case", caseTwin: true},
		{name: "an external edit restores the old reference after the commit", restoreOld: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			oldRef, oldName, err := connection.StoreNewKey(home, "anthropic", "anthropic", oldKey, oldKeyTime)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{
				Version:     config.SchemaVersion,
				Connections: map[string]config.Connection{"anthropic": {Provider: "anthropic", APIKey: oldRef}},
				Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "anthropic", Model: "claude-sonnet-4-20250514"}},
				Security:    &sp.Selection{Version: sp.SchemaVersion, Profile: sp.ProfileReasonable},
			}
			if c.caseTwin {
				twin := strings.Replace(string(oldRef), "/keys/"+oldName, "/keys/"+strings.ToUpper(oldName[:1])+oldName[1:], 1)
				cfg.Connections["Anthropic"] = config.Connection{Provider: "anthropic", APIKey: config.SecretRef(twin)}
			}
			if err := cfg.SaveToDir(cfgDir); err != nil {
				t.Fatal(err)
			}
			if c.restoreOld {
				defer tui.WrapConnectionSave(nil, func() { writeAnthropicConfig(t, cfgDir, oldRef, "") })()
			}
			r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(nil)}, tui.Options{}, plainTheme(), 100, 30)
			r.open()
			pasteKeyAndSave(r.s, 2, newKey)
			if !strings.Contains(r.frame(), "ok: Saved. Chat is ready.") {
				t.Fatalf("save did not finish:\n%s", r.frame())
			}
			if got, err := os.ReadFile(connection.KeyPath(home, oldName)); err != nil || string(got) != oldKey {
				t.Fatalf("old key file after a successful save: %v", err)
			}
			if c.restoreOld {
				loaded, err := config.LoadFromDir(cfgDir)
				if err != nil {
					t.Fatal(err)
				}
				if ref := loaded.Connections["anthropic"].APIKey; ref != oldRef || resolveRef(t, ref) != oldKey {
					t.Fatalf("restored ref = %q does not resolve to the old key", ref)
				}
			}
		})
	}
}

func TestConnectionSaveWarnsWhenNewKeyCannotBeRemoved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory mode bits are not checked on Windows")
	}
	const newKey = "sk-ant-api03-new-pasted-0123456789"
	for name, th := range map[string]tui.Theme{"color": colorTheme(true), "plain": plainTheme()} {
		t.Run(name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
			keys := filepath.Join(home, config.DirName, "keys")
			t.Cleanup(func() { _ = os.Chmod(keys, 0o700) })
			defer tui.WrapConnectionSave(func() {
				writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "claude-haiku-4-5")
				if err := os.Chmod(keys, 0o500); err != nil {
					t.Fatal(err)
				}
			}, nil)()
			r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(nil)}, tui.Options{}, th, 100, 30)
			r.open()
			pasteKeyAndSave(r.s, 1, newKey)
			frame := flat(r.frame())
			for _, want := range []string{"config.yaml changed on disk since this page loaded. Not saved.", "Couldn't remove a new key file in ~/.cvkeharness/keys. Remove it by hand."} {
				if !strings.Contains(frame, want) {
					t.Fatalf("result lacks %q:\n%s", want, r.frame())
				}
			}
			names := keyFiles(t, home)
			if len(names) != 1 {
				t.Fatalf("key files = %v, want the one that couldn't be removed", names)
			}
			for _, bad := range []string{names[0], strings.TrimPrefix(names[0], "anthropic-"), "permission", "denied", "Can't remove"} {
				if strings.Contains(frame, bad) {
					t.Fatalf("warning shows %q:\n%s", bad, r.frame())
				}
			}
		})
	}
}

func TestConnectionSaveRepairIgnoresPathsInsideValues(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeRawConfig(t, cfgDir, "version: 2\nconnections:\n  anthropic:\n    provider: anthropic\n    api_key: env://ANTHROPIC_API_KEY\nmodels:\n  primary:\n    connection: anthropic\n    model: claude-sonnet-4-5\n  fast:\n    connection: connections.anthropic.provider\n    model: x\n")
	if _, problems, err := config.LoadForRepair(cfgDir); err != nil || len(problems) != 1 || !strings.HasPrefix(problems[0], "models.fast.connection: ") || !strings.Contains(problems[0], `"connections.anthropic.provider"`) {
		t.Fatalf("LoadForRepair() = %q, %v", problems, err)
	}
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{}, plainTheme(), 100, 30)
	r.open()
	focusTop(r.s)
	for range 3 {
		sendKey(r.s, keyDown)
	}
	sendKey(r.s, keyEnter)
	for range 20 {
		sendKey(r.s, keyUp)
	}
	sendKey(r.s, keyEnter)
	if l := lineWith(r.frame(), "Fast model        "); !strings.Contains(l, "Same as primary model") {
		t.Fatalf("Fast row = %q", l)
	}
	selectLMStudio(r.s)
	pickPrimary(r.s, 2, "qwen-coder")
	pressSave(r.s)
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatalf("save failed: %v\n%s", err, r.frame())
	}
	if _, ok := loaded.Connections["anthropic"]; !ok {
		t.Fatalf("a quoted value in another field's problem deleted the anthropic connection: %+v", loaded.Connections)
	}
}

func TestShellRefusesSaveStartedDuringTurn(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
	before := readFile(t, config.PathIn(cfgDir))
	run := heldRunner{release: make(chan struct{})}
	defer close(run.release)
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{Runner: run}, colorTheme(true), 100, 30)
	r.open()
	pickPrimary(r.s, 2, "claude-opus-4-5")
	sendKey(r.s, keyDown)
	sendKey(r.s, keyDown)
	sendKey(r.s, keyDown)
	_, accepted := r.s.Update(keyEnter)
	started := msgsOf(accepted)
	r.s.Update(tui.SubmitPromptMsg{Prompt: "queued before the start message"})
	if !r.s.Running() {
		t.Fatal("the queued turn did not start")
	}
	for _, m := range started {
		_, next := r.s.Update(m)
		for _, n := range msgsOf(next) {
			r.s.Update(n)
		}
	}
	frame := r.frame()
	if got := readFile(t, config.PathIn(cfgDir)); got != before || len(backups(t, cfgDir)) != 0 || len(r.got) != 0 {
		t.Fatalf("the save ran during a turn (rebuilds %d):\n%s", len(r.got), frame)
	}
	if !strings.Contains(frame, "Waits until the turn finishes. Changes are kept.") || !strings.Contains(lineWith(frame, "Primary model"), "claude-opus-4-5") || !strings.Contains(frame, "Unsaved changes") {
		t.Fatalf("refused save lost the draft or the reason:\n%s", frame)
	}
	if !r.s.Running() {
		t.Fatal("the refused save stopped the turn")
	}
}

func TestStaleConnectionStateDropped(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
	next := connection.CheckResult{State: connection.KeyWorks, Models: anthropicModels}
	check := func(ctx context.Context, p connection.Provider, base, key string) connection.CheckResult {
		if p.ID == "lmstudio" {
			return stubCheck(false, nil)(ctx, p, base, key)
		}
		return next
	}
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, Check: check}, tui.Options{}, plainTheme(), 100, 30)
	r.open()
	pickPrimary(r.s, 2, "claude-opus-4-5")
	next = connection.CheckResult{State: connection.Unreachable, Detail: "api.anthropic.com (timed out after 10s)"}
	pressSave(r.s)
	if r.s.Status().Conn != connection.Unreachable || !strings.Contains(r.frame(), "Check again") {
		t.Fatalf("first save: conn %v\n%s", r.s.Status().Conn, r.frame())
	}
	next = connection.CheckResult{State: connection.Rejected, Detail: "401 invalid x-api-key"}
	_, recheck := r.s.Update(keyEnter)
	var late []tea.Msg
	for _, m := range msgsOf(recheck) {
		_, next := r.s.Update(m)
		late = append(late, msgsOf(next)...)
	}
	if len(late) == 0 {
		t.Fatal("the recheck emitted no state message")
	}
	next = connection.CheckResult{State: connection.KeyWorks, Models: anthropicModels}
	pickPrimary(r.s, 2, "claude-haiku-4-5")
	pressSave(r.s)
	if r.s.Status().Conn != connection.KeyWorks {
		t.Fatalf("newer save: conn %v", r.s.Status().Conn)
	}
	for _, m := range late {
		r.s.Update(m)
	}
	if r.s.Status().Conn != connection.KeyWorks {
		t.Fatalf("a late recheck changed the badge to %v", r.s.Status().Conn)
	}
}

func TestConnectionSaveRepairKeepsHealthyPrimary(t *testing.T) {
	for _, c := range []struct {
		name, yaml, oldID string
		kept              bool
	}{
		{"healthy primary with an empty model", "version: 2\nconnections:\n  anthropic:\n    provider: anthropic\n    api_key: env://ANTHROPIC_API_KEY\nmodels:\n  primary:\n    connection: anthropic\n    model: \"\"\n", "anthropic", true},
		{"unsupported provider", "version: 2\nconnections:\n  a:\n    provider: gemini\nmodels:\n  primary:\n    connection: a\n    model: gemini-pro\n", "a", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			writeRawConfig(t, cfgDir, c.yaml)
			r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{}, plainTheme(), 100, 30)
			r.open()
			selectLMStudio(r.s)
			if !strings.Contains(lineWith(r.frame(), "Provider          "), "LM Studio") {
				t.Fatalf("provider not switched:\n%s", r.frame())
			}
			pickPrimary(r.s, 2, "qwen-coder")
			pressSave(r.s)
			loaded, err := config.LoadFromDir(cfgDir)
			if err != nil {
				t.Fatalf("save failed: %v\n%s", err, r.frame())
			}
			if _, ok := loaded.Connections[c.oldID]; ok != c.kept {
				t.Fatalf("old connection kept = %v, want %v: %+v", ok, c.kept, loaded.Connections)
			}
			if p := loaded.Models.Primary; loaded.Connections[p.Connection].Provider != "lmstudio" || p.Model != "qwen-coder" {
				t.Fatalf("primary = %+v", p)
			}
		})
	}
}

func TestTurnsWaitForSaveAndRebuild(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
	var ran atomic.Int32
	run := countingRunner{n: &ran}
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{
		Runner: run,
		OnConfigReady: func(*config.Config) (tui.SessionReady, error) {
			return tui.SessionReady{Runner: run, Status: defaultStatus()}, nil
		},
	}, plainTheme(), 100, 30)
	r.open()
	pickPrimary(r.s, 2, "claude-opus-4-5")
	sendKey(r.s, keyDown)
	sendKey(r.s, keyDown)
	sendKey(r.s, keyDown)
	_, cmd := r.s.Update(keyEnter)
	var started []tea.Msg
	for _, m := range msgsOf(cmd) {
		if _, ok := m.(tui.ConnectionSaveStartedMsg); ok {
			started = append(started, m)
		}
	}
	if len(started) != 1 {
		t.Fatalf("save emitted %d start messages", len(started))
	}
	_, held := r.s.Update(started[0])
	sendKey(r.s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}, Alt: true})
	refused := func(stage string) {
		t.Helper()
		sendRunes(r.s, "hello")
		sendKey(r.s, keyEnter)
		r.s.Update(tui.SubmitPromptMsg{Prompt: "direct"})
		frame := r.frame()
		if r.s.Running() || ran.Load() != 0 || !strings.Contains(frame, "Waiting for the save to finish.") || !strings.Contains(lineWith(frame, "› "), "hello") {
			t.Fatalf("%s: turn admitted (runs %d) or composer text lost:\n%s", stage, ran.Load(), frame)
		}
		for range len("hello") {
			r.s.Update(tea.KeyMsg{Type: tea.KeyBackspace})
		}
	}
	refused("while saving")
	var rebuild tea.Cmd
	for _, m := range msgsOf(held) {
		_, next := r.s.Update(m)
		for _, n := range msgsOf(next) {
			if saved, ok := n.(tui.ConnectionSavedMsg); ok {
				_, rebuild = r.s.Update(saved)
			} else {
				r.s.Update(n)
			}
		}
	}
	if rebuild == nil {
		t.Fatal("the save never asked for a rebuild")
	}
	refused("while rebuilding")
	driveCmd(r.s, rebuild)
	sendRunes(r.s, "hello")
	_, submit := r.s.Update(keyEnter)
	for _, m := range msgsOf(submit) {
		r.s.Update(m)
	}
	if !r.s.Running() {
		t.Fatalf("turn after the rebuild was not admitted:\n%s", r.frame())
	}
}

func TestRebuildRunsInCommandAndKeepsLatest(t *testing.T) {
	th := plainTheme()
	var calls atomic.Int32
	var applied, released, retired []string
	s := tui.New(tui.Options{
		Runner: countingRunner{n: new(atomic.Int32)}, Status: defaultStatus(), Theme: &th, Width: 100, Height: 30,
		OnConfigReady: func(c *config.Config) (tui.SessionReady, error) {
			calls.Add(1)
			model := c.Models.Primary.Model
			st := defaultStatus()
			st.Model = model
			return tui.SessionReady{
				Runner: countingRunner{n: new(atomic.Int32)}, Status: st,
				Apply: func() func() {
					applied = append(applied, model)
					return func() { retired = append(retired, "before "+model) }
				},
				Release: func() { released = append(released, model) },
			}, nil
		},
	})
	defer s.Close()
	saved := func(model string) tui.ConnectionSavedMsg {
		return tui.ConnectionSavedMsg{Config: &config.Config{Models: config.ModelsConfig{Primary: config.ModelBinding{Connection: "a", Model: model}}}, Check: connection.CheckResult{State: connection.KeyWorks}}
	}
	_, first := s.Update(saved("model-a"))
	if calls.Load() != 0 {
		t.Fatal("OnConfigReady ran inside Update")
	}
	_, second := s.Update(saved("model-b"))
	if second != nil && len(msgsOf(second)) != 0 || calls.Load() != 0 {
		t.Fatalf("a second rebuild started while one was in flight (calls %d)", calls.Load())
	}
	results := msgsOf(first)
	if calls.Load() != 1 || len(applied)+len(released)+len(retired) != 0 {
		t.Fatalf("after running the command: calls %d, applied %v, released %v, retired %v", calls.Load(), applied, released, retired)
	}
	var next []tea.Msg
	for _, m := range results {
		_, c := s.Update(m)
		if len(applied)+len(released) != 0 {
			t.Fatalf("a superseded rebuild was applied or released inside Update: applied %v, released %v", applied, released)
		}
		next = append(next, msgsOf(c)...)
	}
	if strings.Join(released, ",") != "model-a" || len(retired) != 0 || calls.Load() != 2 {
		t.Fatalf("superseded rebuild: released %v, retired %v, calls %d", released, retired, calls.Load())
	}
	for _, m := range next {
		_, c := s.Update(m)
		if strings.Join(applied, ",") != "model-b" || len(retired) != 0 {
			t.Fatalf("accepting the latest rebuild: applied %v, retired %v inside Update", applied, retired)
		}
		msgsOf(c)
	}
	if strings.Join(retired, ",") != "before model-b" || strings.Join(released, ",") != "model-a" || s.Status().Model != "model-b" {
		t.Fatalf("applied %v, released %v, retired %v, status model %q", applied, released, retired, s.Status().Model)
	}
	if b := s.Chat().Block(); b.Kind != tui.ChatReady || s.Status().Conn != connection.KeyWorks {
		t.Fatalf("after the rebuild: block %+v, conn %v", b, s.Status().Conn)
	}
}

func TestSlashConnectDuringTurnOpensPage(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	run := heldRunner{release: make(chan struct{})}
	defer close(run.release)
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{Runner: run}, colorTheme(true), 100, 30)
	r.s.Update(tui.SubmitPromptMsg{Prompt: "long task"})
	if !r.s.Running() {
		t.Fatal("turn did not start")
	}
	sendRunes(r.s, "/connect")
	sendKey(r.s, keyEnter)
	if r.s.ActiveView() != tui.ViewConfig || !strings.Contains(r.frame(), "Config › Connection") {
		t.Fatalf("/connect during a turn did not open the page (view %s):\n%s", r.s.ActiveView(), r.frame())
	}
	if !r.s.Running() {
		t.Fatal("/connect stopped the running turn")
	}
}

func TestEditConfigInsteadShowsNote(t *testing.T) {
	for name, th := range map[string]tui.Theme{"color": colorTheme(true), "plain": plainTheme()} {
		t.Run(name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			var ran atomic.Int32
			r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{Runner: countingRunner{n: &ran}, StartupBlock: tui.ChatBlock{Kind: tui.ChatNotConnected}}, th, 80, 24)
			if frame := r.frame(); !strings.Contains(lineWith(frame, "Enter Connect a model"), "e Edit config.yaml") {
				t.Fatalf("footer lacks the e hint:\n%s", frame)
			}
			sendKey(r.s, runeKey("e"))
			frame := r.frame()
			assertFrameBounds(t, r.s.View(), 80, 24)
			if !strings.Contains(flat(frame), "Edit "+filepath.FromSlash("~/.cvkeharness/config.yaml")+", then press r on the Config tab.") {
				t.Fatalf("no edit note:\n%s", frame)
			}
			if r.s.ActiveView() != tui.ViewChat || ran.Load() != 0 || r.s.HasModal() {
				t.Fatalf("e launched something (view %s, runs %d)", r.s.ActiveView(), ran.Load())
			}
		})
	}
}

func TestStatusBarPlainBadgeForEveryState(t *testing.T) {
	st := defaultStatus()
	for state, want := range map[connection.State]string{
		connection.NotSetUp:        "Not set up",
		connection.SavedNotChecked: "warning: Saved, not checked",
		connection.Checking:        "Checking",
		connection.KeyWorks:        "ok: Key works",
		connection.Rejected:        "error: Rejected",
		connection.Unreachable:     "warning: Not reachable",
		connection.Working:         "ok: Working",
		connection.Broken:          "error: Can't connect",
	} {
		st.Conn = state
		bar := tui.RenderStatusBar(st, plainTheme(), 140)
		if !strings.HasSuffix(bar, " | "+want) {
			t.Errorf("plain status for %v = %q, want it to end with %q", state, bar, " | "+want)
		}
	}
}

func TestConnectionSavePastedKeyForMixedCaseConnectionID(t *testing.T) {
	const secret = "sk-ant-api03-mixed-case-conn-0123456789"
	home, cfgDir := privateTempHome(t)
	cfg := &config.Config{
		Version:     config.SchemaVersion,
		Connections: map[string]config.Connection{"Anthropic": {Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"}},
		Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "Anthropic", Model: "claude-sonnet-4-20250514"}},
		Security:    &sp.Selection{Version: sp.SchemaVersion, Profile: sp.ProfileReasonable},
		Sandbox:     config.SandboxPreferred,
	}
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(nil)}, tui.Options{}, plainTheme(), 80, 24)
	r.open()
	pasteKeyAndSave(r.s, 1, secret)
	frame := r.frame()
	if !strings.Contains(frame, "ok: Saved. Chat is ready.") || strings.Contains(frame, "Can't save the key") {
		t.Fatalf("saving a pasted key for connection Anthropic:\n%s", frame)
	}
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	conn, ok := loaded.Connections["Anthropic"]
	if !ok || len(loaded.Connections) != 1 || loaded.Models.Primary.Connection != "Anthropic" {
		t.Fatalf("connections after save = %v, primary = %q; want the Anthropic ID unchanged", loaded.Connections, loaded.Models.Primary.Connection)
	}
	if resolveRef(t, conn.APIKey) != secret {
		t.Fatal("the saved ref does not resolve to the pasted key")
	}
	if names := keyFiles(t, home); len(names) != 1 || !regexp.MustCompile(`^anthropic-\d{8}-\d{6}$`).MatchString(names[0]) {
		t.Fatalf("key files = %v, want one anthropic-<UTC> file", names)
	}
}

func TestConnectionSaveKeyStoreErrorIsNotPrefixedTwice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	if err := os.Mkdir(filepath.Join(cfgDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(cfgDir, "keys"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(nil)}, tui.Options{}, plainTheme(), 100, 30)
	r.open()
	pasteKeyAndSave(r.s, 1, "sk-ant-api03-loose-dir-0123456789")
	got := flat(r.frame())
	want := "error: Can't save the key: ~/.cvkeharness/keys is readable by other users. Run chmod 700 ~/.cvkeharness/keys and try again."
	if !strings.Contains(got, want) || strings.Contains(got, "Couldn't save config.yaml: Can't save the key") {
		t.Fatalf("key store error copy:\n%s\nwant %q", r.frame(), want)
	}
}

func TestConnectionSaveFileKeyMustResolve(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture files need an owner-only DACL on Windows")
	}
	const goodKey = "sk-ant-api03-file-key-resolves-0123456789"
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	dir := filepath.Join(home, "secrets")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	empty, good := filepath.Join(dir, "empty.key"), filepath.Join(dir, "good.key")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(good, []byte(goodKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(nil)}, tui.Options{}, plainTheme(), 100, 30)
	r.open()
	before := readFile(t, config.PathIn(cfgDir))
	focusTop(r.s)
	sendKey(r.s, keyDown)
	sendKey(r.s, keyEnter)
	sendKey(r.s, keyDown)
	sendKey(r.s, runeKey(empty))
	reason := "The file is empty. Write the key to it, then try again."
	if got := flat(r.frame()); !strings.Contains(got, "error: Can't use this file") || !strings.Contains(got, reason) {
		t.Fatalf("an empty key file is not refused at entry:\n%s", r.frame())
	}
	sendKey(r.s, keyEnter)
	if got := flat(r.frame()); !strings.Contains(got, "error: API key: "+reason) {
		t.Fatalf("Save was not blocked for an unresolvable key file:\n%s", r.frame())
	}
	if readFile(t, config.PathIn(cfgDir)) != before || len(r.got) != 0 {
		t.Fatal("an unresolvable key file was saved")
	}
	sendKey(r.s, tea.KeyMsg{Type: tea.KeyCtrlU})
	sendKey(r.s, runeKey(good))
	if got := flat(r.frame()); !strings.Contains(got, "ok: File found") || strings.Contains(got, goodKey) {
		t.Fatalf("a good key file is not accepted:\n%s", r.frame())
	}
	sendKey(r.s, keyEnter)
	if got := flat(r.frame()); !strings.Contains(got, "ok: Saved. Chat is ready.") {
		t.Fatalf("saving a good key file:\n%s", r.frame())
	}
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if ref := loaded.Connections["anthropic"].APIKey; resolveRef(t, ref) != goodKey {
		t.Fatalf("saved ref %q does not resolve to the file's key", ref)
	}
}

func TestConnectionSaveRefusesKeyFileEmptiedAfterCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture files need an owner-only DACL on Windows")
	}
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	path := filepath.Join(home, "late.key")
	if err := os.WriteFile(path, []byte("sk-ant-api03-late-emptied-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(nil)}, tui.Options{}, plainTheme(), 100, 30)
	r.open()
	before := readFile(t, config.PathIn(cfgDir))
	focusTop(r.s)
	sendKey(r.s, keyDown)
	sendKey(r.s, keyEnter)
	sendKey(r.s, keyDown)
	sendKey(r.s, runeKey(path))
	if got := flat(r.frame()); !strings.Contains(got, "ok: File found") {
		t.Fatalf("key file not accepted at entry:\n%s", r.frame())
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	sendKey(r.s, keyEnter)
	if got := flat(r.frame()); !strings.Contains(got, "The file is empty. Write the key to it, then try again.") || strings.Contains(got, "Saved") {
		t.Fatalf("a key file emptied after its check was saved:\n%s", r.frame())
	}
	if readFile(t, config.PathIn(cfgDir)) != before || len(r.got) != 0 {
		t.Fatal("config.yaml changed for an unresolvable key file")
	}
}

func TestEscOnConnectionPageDuringTurnGoesToThePage(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	run := heldRunner{release: make(chan struct{})}
	defer close(run.release)
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{Runner: run}, colorTheme(true), 100, 30)
	r.s.Update(tui.SubmitPromptMsg{Prompt: "long task"})
	if !r.s.Running() {
		t.Fatal("turn did not start")
	}
	r.open()
	focusTop(r.s)
	sendKey(r.s, keyDown)
	sendKey(r.s, keyDown)
	sendKey(r.s, keyEnter)
	if !strings.Contains(flat(r.frame()), "Enter Use model") {
		t.Fatalf("Primary list did not open:\n%s", r.frame())
	}
	r.s.Update(keyEsc)
	if frame := r.frame(); strings.Contains(flat(frame), "Enter Use model") || !strings.Contains(frame, "Config › Connection") {
		t.Fatalf("Esc did not close the Primary list:\n%s", frame)
	}
	r.s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}, Alt: true})
	if frame := r.frame(); !r.s.Running() || strings.Contains(frame, "Cancelling turn") {
		t.Fatalf("Esc on the Connection page cancelled the turn:\n%s", frame)
	}
}

func TestRefreshAfterHandEditReconnectsChat(t *testing.T) {
	for name, block := range map[string]tui.ChatBlock{
		"not connected": {Kind: tui.ChatNotConnected},
		"can't connect": {Kind: tui.ChatBroken, Cause: "API key: ANTHROPIC_API_KEY isn't set in this process"},
	} {
		t.Run(name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{StartupBlock: block}, plainTheme(), 100, 30)
			writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
			sendKey(r.s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}, Alt: true})
			if len(r.got) != 0 {
				t.Fatal("opening the Config tab rebuilt the session")
			}
			sendKey(r.s, runeKey("r"))
			if len(r.got) != 1 || r.got[0].Models.Primary.Connection != "anthropic" {
				t.Fatalf("pressing r after a hand edit rebuilt %d time(s), want once with the edited config", len(r.got))
			}
			if b := r.s.Chat().Block(); b.Kind != tui.ChatReady {
				t.Fatalf("Chat block after r = %+v, want ready", b)
			}
			if st := r.s.Status().Conn; st != connection.SavedNotChecked {
				t.Fatalf("status after r = %v, want Saved, not checked", st)
			}
			if bar := strings.SplitN(r.frame(), "\n", 2)[0]; !strings.Contains(bar, "Saved, not checked") {
				t.Fatalf("status bar after r: %q", bar)
			}
			sendKey(r.s, runeKey("r"))
			if len(r.got) != 1 {
				t.Fatalf("pressing r again with nothing changed rebuilt again (%d rebuilds)", len(r.got))
			}
			sendKey(r.s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}, Alt: true})
			if frame := r.frame(); strings.Contains(frame, "Security profile changed") || strings.Contains(frame, "Not connected") || strings.Contains(frame, "Can't connect") {
				t.Fatalf("Chat after r:\n%s", frame)
			}
		})
	}
}

func TestRefreshReloadWaitsForTheTurn(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	hash, err := config.FileHash(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	run := heldRunner{release: make(chan struct{})}
	defer close(run.release)
	r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{Runner: run, ConfigHash: hash}, plainTheme(), 100, 30)
	sendKey(r.s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}, Alt: true})
	sendKey(r.s, runeKey("r"))
	if len(r.got) != 0 {
		t.Fatal("r rebuilt a session whose config did not change")
	}
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "claude-haiku-4-5")
	r.s.Update(tui.SubmitPromptMsg{Prompt: "long task"})
	if !r.s.Running() {
		t.Fatal("turn did not start")
	}
	sendKey(r.s, runeKey("r"))
	if frame := r.frame(); len(r.got) != 0 || !strings.Contains(frame, "Waits until the turn finishes, then reconnects Chat.") {
		t.Fatalf("r during a turn rebuilt %d time(s) or gave no note:\n%s", len(r.got), frame)
	}
	if !r.s.Running() {
		t.Fatal("r cancelled the running turn")
	}
	_, next := r.s.Update(tui.TurnFinishedMsg{})
	driveCmd(r.s, next)
	if len(r.got) != 1 || r.got[0].Models.Fast.Model != "claude-haiku-4-5" {
		t.Fatalf("the pending reload did not run once the turn finished (%d rebuilds)", len(r.got))
	}
	if frame := r.frame(); strings.Contains(frame, "Waits until the turn finishes") {
		t.Fatalf("the wait note stayed after the reload:\n%s", frame)
	}
}

func pumpForQuit(s *tui.Shell, cmd tea.Cmd) bool {
	queue := []tea.Cmd{cmd}
	for steps := 0; len(queue) > 0 && steps < 200; steps++ {
		next := queue[0]
		queue = queue[1:]
		if next == nil {
			continue
		}
		msg := next()
		switch m := msg.(type) {
		case nil:
		case tea.QuitMsg:
			return true
		case tea.BatchMsg:
			queue = append(queue, m...)
		default:
			_, follow := s.Update(m)
			queue = append(queue, follow)
		}
	}
	return false
}

func TestQuitDuringSaveWaitsForTheSave(t *testing.T) {
	quitters := map[string]func(*tui.Shell) tea.Cmd{
		"q": func(s *tui.Shell) tea.Cmd { _, cmd := s.Update(runeKey("q")); return cmd },
		"ctrl+c": func(s *tui.Shell) tea.Cmd {
			_, cmd := s.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
			return cmd
		},
		"/quit": func(s *tui.Shell) tea.Cmd {
			s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}, Alt: true})
			sendRunes(s, "/quit")
			_, cmd := s.Update(keyEnter)
			s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}, Alt: true})
			return cmd
		},
	}
	for name, quitWith := range quitters {
		t.Run(name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
			t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-value-0123")
			r := newSaveRig(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, tui.Options{}, plainTheme(), 100, 30)
			r.open()
			pickPrimary(r.s, 2, "claude-opus-4-5")
			sendKey(r.s, keyDown)
			sendKey(r.s, keyDown)
			sendKey(r.s, keyDown)
			_, started := r.s.Update(keyEnter)
			var finished []tea.Msg
			for _, m := range msgsOf(started) {
				_, dispatch := r.s.Update(m)
				finished = append(finished, msgsOf(dispatch)...)
			}
			if len(finished) == 0 {
				t.Fatal("the save was not dispatched")
			}
			if pumpForQuit(r.s, quitWith(r.s)) {
				t.Fatal("quitting abandoned the save in flight")
			}
			if frame := r.frame(); !strings.Contains(frame, "Quits when the save finishes.") {
				t.Fatalf("no note while quit waits for the save:\n%s", frame)
			}
			quitted := false
			for _, m := range finished {
				_, next := r.s.Update(m)
				quitted = pumpForQuit(r.s, next) || quitted
			}
			if !quitted {
				t.Fatal("the TUI did not quit after the save finished")
			}
			if !strings.Contains(readFile(t, config.PathIn(cfgDir)), "claude-opus-4-5") {
				t.Fatal("the save did not finish before quitting")
			}
		})
	}
}

func TestAuthFailedTurnMarksConnectionBroken(t *testing.T) {
	th := plainTheme()
	var ran atomic.Int32
	s := tui.New(tui.Options{Runner: countingRunner{n: &ran}, Status: defaultStatus(), Theme: &th, Width: 100, Height: 30})
	defer s.Close()
	s.Update(tui.SubmitPromptMsg{Prompt: "hi"})
	s.Update(tui.TurnFinishedMsg{})
	if s.Status().Conn != connection.Working {
		t.Fatalf("conn after a successful turn = %v", s.Status().Conn)
	}
	s.Update(tui.SubmitPromptMsg{Prompt: "server trouble"})
	s.Update(tui.TurnFinishedMsg{Err: fmt.Errorf("agent: %w", &provider.APIError{Provider: "anthropic", Status: http.StatusInternalServerError, Message: "overloaded"})})
	if s.Status().Conn != connection.Working {
		t.Fatalf("a 500 changed conn to %v", s.Status().Conn)
	}
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		s.Update(tui.SubmitPromptMsg{Prompt: "auth trouble"})
		s.Update(tui.TurnFinishedMsg{Err: fmt.Errorf("agent: %w", &provider.APIError{Provider: "anthropic", Status: status, Message: "invalid x-api-key"})})
		if s.Status().Conn != connection.Broken || !strings.Contains(s.View(), "error: Can't connect") {
			t.Fatalf("conn after HTTP %d = %v:\n%s", status, s.Status().Conn, s.View())
		}
		s.Update(tui.SubmitPromptMsg{Prompt: "fixed"})
		s.Update(tui.TurnFinishedMsg{})
		if s.Status().Conn != connection.Working {
			t.Fatalf("conn after recovering from HTTP %d = %v", status, s.Status().Conn)
		}
	}
}

func TestBlockedComposerRefusesTyping(t *testing.T) {
	for name, block := range map[string]tui.ChatBlock{
		"not connected": {Kind: tui.ChatNotConnected},
		"can't connect": {Kind: tui.ChatBroken, Cause: "API key: ANTHROPIC_API_KEY isn't set in this process"},
	} {
		t.Run(name, func(t *testing.T) {
			th := plainTheme()
			s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 100, Height: 30, StartupBlock: block})
			defer s.Close()
			placeholder := map[tui.ChatBlockKind]string{tui.ChatNotConnected: "Connect a model to start chatting", tui.ChatBroken: "Fix the connection to send"}[block.Kind]
			sendRunes(s, "hello there")
			s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("pasted text"), Paste: true})
			s.Update(tea.KeyMsg{Type: tea.KeyCtrlJ})
			if frame := s.View(); strings.Contains(frame, "hello") || strings.Contains(frame, "pasted") || !strings.Contains(frame, placeholder) {
				t.Fatalf("the blocked composer took typing:\n%s", frame)
			}
			sendRunes(s, "/nope")
			if frame := s.View(); !strings.Contains(frame, "/nope") {
				t.Fatalf("a slash command could not be typed:\n%s", frame)
			}
			s.Update(keyEnter)
			if frame := s.View(); strings.Contains(frame, "/nope") || !strings.Contains(frame, placeholder) {
				t.Fatalf("Enter on a blocked composer did not show why:\n%s", frame)
			}
		})
	}
}
