//go:build unix

// Tests the ChatGPT plan connection with fake logins and a fake codex executable.

package tui

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/sandbox"
)

const codexTestSig = "CVKE-TUI-FAKE-CODEX-SIG-q7Rn"

func codexLoginBody(exp time.Time) string {
	claims, _ := json.Marshal(map[string]any{"exp": exp.Unix()})
	enc := base64.RawURLEncoding.EncodeToString
	return `{"auth_mode":"chatgpt","tokens":{"access_token":"` + enc([]byte(`{"alg":"none"}`)) + "." + enc(claims) + "." + codexTestSig + `"}}`
}

const codexModelsBody = `{"models":[{"slug":"gpt-zeta","visibility":"list"},{"slug":"gpt-hidden","visibility":"hide"},{"slug":"gpt-alpha","visibility":"list"}]}`

type codexRig struct {
	t                 *testing.T
	s                 *Shell
	cv                *ConfigView
	home, cfgDir, bin string
	env               map[string]string
	ran               []*exec.Cmd
	busy              string
	keyCheck          bool
	seen              strings.Builder
}

func newCodexRig(t *testing.T) *codexRig {
	t.Helper()
	home := privateTempDir(t)
	r := &codexRig{t: t, home: home, cfgDir: filepath.Join(home, config.DirName), bin: filepath.Join(home, "bin")}
	r.env = map[string]string{"PATH": r.bin + string(os.PathListSeparator) + "/usr/bin" + string(os.PathListSeparator) + "/bin"}
	return r
}

func (r *codexRig) write(path, body string, mode os.FileMode) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		r.t.Fatal(err)
	}
}

func (r *codexRig) login(body string) {
	r.write(filepath.Join(r.home, ".codex", "auth.json"), body, 0o600)
}

func (r *codexRig) models() {
	r.write(filepath.Join(r.home, ".codex", "models_cache.json"), codexModelsBody, 0o644)
}

func (r *codexRig) codex(script string) {
	r.write(filepath.Join(r.bin, "codex"), "#!/bin/sh\necho \"$PWD|$HOME|$*\" >>\"$HOME/calls\"\n"+script+"\n", 0o755)
}

func (r *codexRig) signsIn() {
	r.write(filepath.Join(r.home, "next.json"), codexLoginBody(time.Now().Add(240*time.Hour)), 0o600)
	r.codex(`mkdir -p -m 700 "$HOME/.codex"; umask 077; cat "$HOME/next.json" >"$HOME/.codex/auth.json"`)
}

func (r *codexRig) calls() string {
	b, _ := os.ReadFile(filepath.Join(r.home, "calls"))
	return string(b)
}

func (r *codexRig) config(cfg *config.Config) {
	r.t.Helper()
	cfg.Version = config.SchemaVersion
	if err := cfg.SaveToDir(r.cfgDir); err != nil {
		r.t.Fatal(err)
	}
}

func (r *codexRig) codexConfig() {
	r.config(&config.Config{
		Connections: map[string]config.Connection{"codex": {Provider: config.ProviderCodex}},
		Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "codex", Model: "gpt-start"}},
	})
}

func (r *codexRig) open(th Theme, w, h int) {
	r.t.Helper()
	r.cv = NewConfigView(ConfigOptions{
		Theme: th, ConfigDir: r.cfgDir, HomeDir: r.home, NoHostProbes: true, WorkDir: filepath.Join(r.home, "work"),
		LookupEnv:     func(k string) (string, bool) { v, ok := r.env[k]; return v, ok },
		SandboxStatus: func() sandbox.Status { return sandbox.Status{Available: true, Mechanism: "seatbelt"} },
		RunDoctor:     func(context.Context, bool) doctor.Report { return doctor.Report{} },
		Check: func(context.Context, connection.Provider, string, string) connection.CheckResult {
			if !r.keyCheck {
				r.t.Error("the ChatGPT plan ran a key check")
			}
			return connection.CheckResult{State: connection.KeyWorks, Models: []string{"gpt-openai"}}
		},
	})
	r.s = New(Options{Views: map[ViewID]View{ViewConfig: r.cv}, Theme: &th, Width: w, Height: h})
	r.t.Cleanup(r.s.Close)
	r.key("4")
	r.key("c")
	r.cv.conn.busy = func() string { return r.busy }
	r.cv.conn.execProcess = func(c *exec.Cmd, done tea.ExecCallback) tea.Cmd {
		r.ran = append(r.ran, c)
		return func() tea.Msg { return done(c.Run()) }
	}
}

func (r *codexRig) drive(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch m := cmd().(type) {
	case nil:
	case tea.BatchMsg:
		for _, c := range m {
			r.drive(c)
		}
	default:
		_, next := r.s.Update(m)
		r.drive(next)
	}
}

func (r *codexRig) key(k string) {
	msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
	switch k {
	case "up":
		msg = tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		msg = tea.KeyMsg{Type: tea.KeyDown}
	case "enter":
		msg = tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		msg = tea.KeyMsg{Type: tea.KeyEsc}
	}
	_, cmd := r.s.Update(msg)
	r.drive(cmd)
}

func (r *codexRig) enterOn(row editRow) {
	r.t.Helper()
	r.cv.conn.focus = row
	if got := r.cv.conn.normFocus(); got != row {
		r.t.Fatalf("row %v cannot be focused; focus = %v", row, got)
	}
	r.key("enter")
}

func (r *codexRig) frame() string {
	r.t.Helper()
	f := ansi.Strip(r.s.View())
	if strings.Contains(f, codexTestSig) || strings.Contains(f, "eyJ") {
		r.t.Fatalf("the frame shows a token:\n%s", f)
	}
	return f
}

func (r *codexRig) wants(texts ...string) {
	r.t.Helper()
	f := strings.Join(strings.Fields(r.frame()), " ")
	for _, want := range texts {
		if !strings.Contains(f, want) {
			r.t.Fatalf("the page lacks %q:\n%s", want, r.frame())
		}
	}
}

func TestChatGPTPlanNewConnection(t *testing.T) {
	r := newCodexRig(t)
	r.signsIn()
	r.models()
	r.open(NewTheme(true, nil), 80, 24)
	r.wants("> ChatGPT plan", "Uses your ChatGPT plan through the Codex login. No API key.")
	r.key("enter")
	r.wants("Provider ChatGPT plan", "> Sign-in", "Not signed in", "Press Enter to sign in")
	for _, bad := range []string{"API key", "Base URL", "soon"} {
		if strings.Contains(r.frame(), bad) {
			t.Fatalf("the page shows %q:\n%s", bad, r.frame())
		}
	}
	r.key("enter")
	r.wants("Signed in", "> Primary model")
	if got, want := r.calls(), r.home+"|"+r.home+"|login\n"; got != want {
		t.Fatalf("codex calls = %q, want %q", got, want)
	}
	if c := r.ran[0]; c.Path != filepath.Join(r.bin, "codex") || !slices.Equal(c.Args[1:], []string{"login"}) {
		t.Fatalf("ran %q %q", c.Path, c.Args)
	}
	r.key("enter")
	r.wants("gpt-zeta", "gpt-alpha", "2 of 2 cached models")
	f := r.frame()
	if strings.Contains(f, "gpt-hidden") || strings.Index(f, "gpt-zeta") > strings.Index(f, "gpt-alpha") {
		t.Fatalf("model list is not the listed entries in file order:\n%s", f)
	}
	r.key("alpha")
	r.wants("> gpt-alpha", `Use "alpha" as typed`)
	r.key("-typed")
	r.key("enter")
	r.enterOn(rowSave)
	r.wants("Saved, not checked (the first message tests the sign-in).", "1 Go to chat")
	cfg, err := config.LoadFromDir(r.cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if conn := cfg.Connections["codex"]; conn.Provider != "codex" || conn.APIKey != "" || conn.BaseURL != "" || cfg.Models.Primary.Model != "alpha-typed" {
		t.Fatalf("saved %+v", cfg)
	}
	raw, _ := os.ReadFile(config.PathIn(r.cfgDir))
	if strings.Contains(string(raw), "api_key") || strings.Contains(string(raw), "base_url") {
		t.Fatalf("config.yaml has a key or a URL:\n%s", raw)
	}
}

func TestChatGPTPlanSwitchesBothWays(t *testing.T) {
	r := newCodexRig(t)
	r.login(codexLoginBody(time.Now().Add(240 * time.Hour)))
	r.models()
	r.codexConfig()
	r.open(NewTheme(true, nil), 100, 30)
	r.enterOn(rowProvider)
	r.wants("Connect a model", "> ChatGPT plan")
	r.key("down")
	r.key("enter")
	r.wants("Provider OpenAI API", "API key")
	r.enterOn(rowReviewer)
	r.wants("ChatGPT plan · gpt-start", "ChatGPT plan · gpt-zeta cached")
	r.key("ZETA")
	r.key("down")
	r.key("enter")
	if d := r.cv.conn.draft; d.reviewer != "gpt-zeta" || d.reviewerConn != "codex" {
		t.Fatalf("reviewer = %q on %q", d.reviewer, d.reviewerConn)
	}
}

func TestChatGPTPlanLoginStates(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		name, body string
		want       []string
	}{
		{"signed in", codexLoginBody(now.Add(240 * time.Hour)), []string{"Signed in"}},
		{"soon", codexLoginBody(now.Add(5*time.Hour + time.Minute)), []string{"Signed in, expires in 5 h", "Run codex once to renew it"}},
		{"very soon", codexLoginBody(now.Add(20*time.Minute + 30*time.Second)), []string{"Signed in, expires in 20 min"}},
		{"expired", codexLoginBody(now.Add(-time.Hour)), []string{"Expired", "Press Enter to sign in again"}},
		{"api key", `{"OPENAI_API_KEY":"sk-fixture-not-a-real-key-000000000000"}`, []string{"API-key mode", "Press Enter to sign in with ChatGPT"}},
		{"not json", `{`, []string{"Can't read the login", "~/.codex/auth.json is not valid JSON", "Press Enter to sign in again"}},
	} {
		for name, th := range map[string]Theme{"plain": NewTheme(true, nil), "color": NewTheme(false, nil)} {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				r := newCodexRig(t)
				r.signsIn()
				r.login(tt.body)
				r.codexConfig()
				r.open(th, 80, 24)
				r.wants(tt.want...)
				if f := r.frame(); strings.Contains(f, "sk-fixture") {
					t.Fatalf("the page shows an API key:\n%s", f)
				}
				for w := 40; w <= 120; w += 5 {
					for i, l := range strings.Split(r.cv.conn.View(w, 20), "\n") {
						if ansi.StringWidth(l) > w {
							t.Fatalf("line %d is wider than %d: %q", i, w, l)
						}
					}
				}
			})
		}
	}
}

func TestChatGPTPlanFixableFileIsRechecked(t *testing.T) {
	r := newCodexRig(t)
	r.signsIn()
	r.codexConfig()
	auth := filepath.Join(r.home, ".codex", "auth.json")
	r.write(auth, codexLoginBody(time.Now().Add(240*time.Hour)), 0o644)
	r.open(NewTheme(true, nil), 80, 24)
	r.wants("Can't read the login", "chmod 600", "then press Enter to check again")
	r.enterOn(rowLogin)
	r.wants("Can't read the login")
	if err := os.Chmod(auth, 0o600); err != nil {
		t.Fatal(err)
	}
	r.enterOn(rowLogin)
	r.wants("Signed in")
	if r.calls() != "" {
		t.Fatalf("codex ran: %q", r.calls())
	}
}

func TestChatGPTPlanSignInAgainAsksFirst(t *testing.T) {
	r := newCodexRig(t)
	r.signsIn()
	r.login(codexLoginBody(time.Now().Add(240 * time.Hour)))
	r.codexConfig()
	r.open(NewTheme(true, nil), 80, 24)
	r.enterOn(rowLogin)
	r.wants("Sign in again?", "Cancel")
	if len(r.ran) != 0 {
		t.Fatal("codex ran before the confirmation")
	}
	pastGuard := func() {
		r.s.View()
		time.Sleep(DefaultInputGuard + 20*time.Millisecond)
	}
	pastGuard()
	r.key("esc")
	if len(r.s.modals) != 0 || len(r.ran) != 0 {
		t.Fatal("cancelling did not close the question")
	}
	r.enterOn(rowLogin)
	pastGuard()
	r.key("enter")
	if len(r.ran) != 1 {
		t.Fatalf("codex ran %d times after the confirmation", len(r.ran))
	}
	r.wants("Signed in with ChatGPT.")
}

func TestChatGPTPlanSignInFailures(t *testing.T) {
	for _, tt := range []struct {
		name, script string
		want         []string
	}{
		{"cancelled by signal", "kill -INT $$", []string{"Sign-in was cancelled.", "Not signed in"}},
		{"cancelled by code", "exit 130", []string{"Sign-in was cancelled.", "Not signed in"}},
		{"killed", "kill -TERM $$", []string{"Sign-in didn't finish (stopped by a signal: terminated).", "run codex login in another terminal", "Not signed in"}},
		{"failed", "exit 3", []string{"Sign-in didn't finish (exit code 3).", "Not signed in"}},
		{"no login written", "exit 0", []string{"Codex finished, but there's no usable sign-in.", "Not signed in"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newCodexRig(t)
			r.codex(tt.script)
			r.codexConfig()
			r.open(NewTheme(true, nil), 80, 24)
			r.enterOn(rowLogin)
			r.wants(tt.want...)
			r.signsIn()
			r.enterOn(rowLogin)
			r.wants("Signed in with ChatGPT.")
		})
	}
}

func TestChatGPTPlanWithoutCodexCLI(t *testing.T) {
	r := newCodexRig(t)
	r.env["PATH"] = r.bin
	r.codexConfig()
	r.open(NewTheme(true, nil), 80, 24)
	r.wants("Not signed in", "Install the Codex CLI, then run codex login.")
	r.enterOn(rowLogin)
	r.wants("The Codex CLI isn't installed.")

	planted := filepath.Join(r.home, "work", "bin")
	r.write(filepath.Join(planted, "codex"), "#!/bin/sh\ntouch \"$HOME/planted\"\n", 0o755)
	r.env["PATH"] = strings.Join([]string{".", "work/bin", planted}, string(os.PathListSeparator))
	r.enterOn(rowLogin)
	r.wants("The Codex CLI is inside the project folder")
	if _, err := os.Stat(filepath.Join(r.home, "planted")); err == nil || len(r.ran) != 0 {
		t.Fatal("a codex from the project folder ran")
	}

	r.env["CODEX_HOME"] = "relative"
	r.enterOn(rowLogin)
	r.wants("Can't read the login", "CODEX_HOME")
	r.env["CODEX_HOME"] = filepath.Join(r.home, "alt", ".codex")
	r.env["PATH"] = r.bin
	r.signsIn()
	r.enterOn(rowLogin)
	r.wants("The CODEX_HOME folder doesn't exist.")
	if len(r.ran) != 0 {
		t.Fatal("codex ran without its home folder")
	}
}

func TestChatGPTPlanDeviceLogin(t *testing.T) {
	const withDevice = `if [ "$2" = "--help" ]; then printf 'Options:\n      --device-auth\n          \n'; exit 0; fi`
	const withoutDevice = `if [ "$2" = "--help" ]; then printf 'Options:\n  -h, --help\n'; exit 0; fi`
	for _, tt := range []struct {
		name, ssh, script string
		want              []string
	}{
		{"ssh connection", "SSH_CONNECTION", withDevice, []string{"login", "--device-auth"}},
		{"ssh tty", "SSH_TTY", withDevice, []string{"login", "--device-auth"}},
		{"ssh, older CLI", "SSH_TTY", withoutDevice, []string{"login"}},
		{"local", "", withDevice, []string{"login"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newCodexRig(t)
			r.codex(tt.script)
			if tt.ssh != "" {
				r.env[tt.ssh] = "placeholder"
			}
			r.codexConfig()
			r.open(NewTheme(true, nil), 80, 24)
			r.enterOn(rowLogin)
			if len(r.ran) != 1 || !slices.Equal(r.ran[0].Args[1:], tt.want) {
				t.Fatalf("ran %v, want %q", r.ran, tt.want)
			}
			if tt.ssh == "" && strings.Contains(r.calls(), "--help") {
				t.Fatalf("asked for help without SSH: %q", r.calls())
			}
		})
	}
}

func TestChatGPTPlanSignInWaitsForTurn(t *testing.T) {
	r := newCodexRig(t)
	r.signsIn()
	r.codexConfig()
	r.open(NewTheme(true, nil), 80, 24)
	r.busy = "a turn is running"
	r.enterOn(rowLogin)
	r.wants("Waits until the turn finishes.")
	if len(r.ran) != 0 {
		t.Fatal("codex took the terminal during a turn")
	}
}

func TestChatGPTPlanSaveNeedsLogin(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		want       string
	}{
		{"missing", "", "ChatGPT sign-in is missing. Not saved."},
		{"expired", codexLoginBody(time.Now().Add(-time.Hour)), "ChatGPT sign-in has expired. Not saved."},
		{"api key", `{"OPENAI_API_KEY":"sk-fixture-not-a-real-key-000000000000"}`, "The Codex CLI uses an API key, not a ChatGPT plan. Not saved."},
		{"unreadable", "{", "Can't read the Codex login. Not saved."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newCodexRig(t)
			r.signsIn()
			if tt.body != "" {
				r.login(tt.body)
			}
			r.codexConfig()
			before, _ := os.ReadFile(config.PathIn(r.cfgDir))
			r.open(NewTheme(true, nil), 80, 24)
			r.enterOn(rowPrimary)
			r.key("gpt-other")
			r.key("enter")
			r.enterOn(rowSave)
			r.wants(tt.want, "Sign in", "Unsaved changes")
			if after, _ := os.ReadFile(config.PathIn(r.cfgDir)); string(after) != string(before) {
				t.Fatalf("config.yaml changed:\n%s", after)
			}
			r.key("enter")
			r.wants("Signed in with ChatGPT.", "gpt-other")
			r.enterOn(rowSave)
			r.wants("Saved, not checked")
		})
	}
	t.Run("signed in elsewhere", func(t *testing.T) {
		r := newCodexRig(t)
		r.codexConfig()
		r.open(NewTheme(true, nil), 80, 24)
		r.login(codexLoginBody(time.Now().Add(240 * time.Hour)))
		r.enterOn(rowSave)
		r.wants("Saved, not checked", "Signed in")
	})
}

func (r *codexRig) mixedConfig(m config.ModelsConfig) {
	r.keyCheck = true
	r.env["OPENAI_API_KEY"] = "sk-fixture-not-a-real-key-000000000000"
	r.t.Setenv("OPENAI_API_KEY", r.env["OPENAI_API_KEY"])
	r.config(&config.Config{
		Connections: map[string]config.Connection{
			"codex":  {Provider: config.ProviderCodex},
			"openai": {Provider: "openai", APIKey: "env://OPENAI_API_KEY"},
		},
		Models: m,
	})
}

func (r *codexRig) saved() config.ModelsConfig {
	r.t.Helper()
	cfg, err := config.LoadFromDir(r.cfgDir)
	if err != nil {
		r.t.Fatal(err)
	}
	return cfg.Models
}

func TestChatGPTPlanSaveChecksChangedBindings(t *testing.T) {
	on := func(conn, model string) config.ModelBinding {
		return config.ModelBinding{Connection: conn, Model: model}
	}
	expired := codexLoginBody(time.Now().Add(-time.Hour))
	for _, row := range []editRow{rowFast, rowReviewer} {
		t.Run("new model "+unsetModelLabel(row), func(t *testing.T) {
			r := newCodexRig(t)
			r.signsIn()
			r.login(expired)
			r.models()
			r.mixedConfig(config.ModelsConfig{Primary: on("openai", "gpt-openai")})
			r.open(NewTheme(true, nil), 80, 24)
			r.enterOn(row)
			for range 9 {
				r.key("down")
			}
			for !strings.Contains(r.frame(), "> ChatGPT plan · gpt-zeta") {
				r.key("up")
			}
			r.key("enter")
			r.enterOn(rowSave)
			r.wants("ChatGPT sign-in has expired. Not saved.", "> Sign in")
			if m := r.saved(); !m.Fast.IsZero() || !m.Reviewer.IsZero() {
				t.Fatalf("saved %+v", m)
			}
			r.codex("exit 3")
			r.key("enter")
			r.wants("Sign-in didn't finish (exit code 3).", "> Sign in")
			r.codex("exit 130")
			r.key("enter")
			r.wants("Sign-in was cancelled.", "> Sign in")
			r.signsIn()
			r.key("enter")
			r.wants("Signed in with ChatGPT.", "> [ Save changes ]")
			r.key("enter")
			r.wants("Saved. Chat is ready.")
			if m := r.saved(); m.Fast.Connection != "codex" && m.Reviewer.Connection != "codex" {
				t.Fatalf("saved %+v", m)
			}
		})
	}
	for _, tt := range []struct {
		name   string
		models config.ModelsConfig
		edit   func(*draft)
		want   string
	}{
		{"other model beside a ChatGPT reviewer", config.ModelsConfig{Primary: on("openai", "gpt-openai"), Reviewer: on("codex", "gpt-zeta")}, func(d *draft) { d.primary = "gpt-next" }, "Saved. Chat is ready."},
		{"other key variable", config.ModelsConfig{Primary: on("openai", "gpt-openai"), Reviewer: on("codex", "gpt-zeta")}, func(d *draft) { d.envVar = "OPENAI_API_KEY_2" }, "Saved"},
		{"ChatGPT reviewer removed", config.ModelsConfig{Primary: on("openai", "gpt-openai"), Reviewer: on("codex", "gpt-zeta")}, func(d *draft) { d.reviewer, d.reviewerConn = "", "" }, "Saved. Chat is ready."},
		{"other reviewer beside a ChatGPT primary", config.ModelsConfig{Primary: on("codex", "gpt-zeta")}, func(d *draft) { d.reviewer, d.reviewerConn = "gpt-openai", "openai" }, "Saved, not checked (the ChatGPT sign-in has expired)."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newCodexRig(t)
			r.signsIn()
			r.login(expired)
			r.mixedConfig(tt.models)
			r.open(NewTheme(true, nil), 100, 30)
			tt.edit(&r.cv.conn.draft)
			r.enterOn(rowSave)
			r.wants(tt.want)
			if strings.Contains(r.frame(), "Not saved") {
				t.Fatalf("an unchanged ChatGPT binding blocked the save:\n%s", r.frame())
			}
		})
	}
}

func TestChatGPTPlanPendingSignInIsDropped(t *testing.T) {
	for _, tt := range []struct {
		name  string
		leave func(r *codexRig)
	}{
		{"provider change", func(r *codexRig) {
			r.enterOn(rowProvider)
			r.key("down")
			r.key("enter")
		}},
		{"provider change and back", func(r *codexRig) {
			r.enterOn(rowProvider)
			r.key("down")
			r.key("enter")
			r.enterOn(rowProvider)
			r.key("up")
			r.key("enter")
		}},
		{"provider list opened", func(r *codexRig) { r.enterOn(rowProvider) }},
		{"discard", func(r *codexRig) {
			r.cv.conn.draft.primary = "gpt-other"
			r.enterOn(rowDiscard)
		}},
		{"save", func(r *codexRig) { r.enterOn(rowSave) }},
		{"page closed", func(r *codexRig) { r.key("esc") }},
		{"page closed and opened", func(r *codexRig) {
			r.key("esc")
			r.key("c")
		}},
		{"other tab", func(r *codexRig) { r.key("2") }},
		{"other tab and back", func(r *codexRig) {
			r.key("2")
			r.key("4")
		}},
		{"help", func(r *codexRig) { r.key("?") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newCodexRig(t)
			r.signsIn()
			r.codexConfig()
			r.open(NewTheme(true, nil), 80, 24)
			page := r.cv.conn
			page.focus = rowLogin
			_, prepared := r.s.Update(tea.KeyMsg{Type: tea.KeyEnter})
			tt.leave(r)
			r.drive(prepared)
			if len(r.ran) != 0 || r.calls() != "" {
				t.Fatalf("the login took the terminal: %q", r.calls())
			}
			if r.cv.conn == page && tt.name != "save" {
				if page.signingIn {
					t.Fatal("the page still waits for the dropped sign-in")
				}
				r.key("4")
				if page.usesCodex() && page.mode == modeEdit && r.s.inline == nil {
					r.enterOn(rowLogin)
					r.wants("Signed in with ChatGPT.")
				}
			}
		})
	}
}

func TestChatGPTPlanPendingSignInOfNewConnection(t *testing.T) {
	r := newCodexRig(t)
	r.signsIn()
	r.open(NewTheme(true, nil), 80, 24)
	r.key("enter")
	_, prepared := r.s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	r.enterOn(rowProvider)
	r.key("down")
	r.key("enter")
	r.drive(prepared)
	r.wants("Provider OpenAI API")
	if len(r.ran) != 0 {
		t.Fatal("the login took the terminal after a provider change")
	}
}

func TestModelMatchesOfOtherConnections(t *testing.T) {
	for _, tt := range []struct{ name, typed, model, conn string }{
		{"part of a ChatGPT model", "zeta", "gpt-zeta", "codex"},
		{"exact ChatGPT model", "gpt-alpha", "gpt-alpha", "codex"},
		{"exact own model", "gpt-openai", "gpt-openai", ""},
		{"no match", "luna", "luna", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newCodexRig(t)
			r.login(codexLoginBody(time.Now().Add(240 * time.Hour)))
			r.models()
			r.mixedConfig(config.ModelsConfig{Primary: config.ModelBinding{Connection: "openai", Model: "gpt-openai"}})
			r.open(NewTheme(true, nil), 80, 24)
			r.enterOn(rowReviewer)
			r.key(tt.typed)
			r.key("enter")
			if d := r.cv.conn.draft; d.reviewer != tt.model || d.reviewerConn != tt.conn {
				t.Fatalf("reviewer = %q on %q, want %q on %q", d.reviewer, d.reviewerConn, tt.model, tt.conn)
			}
		})
	}
}

func TestChatGPTPlanWithoutCacheIsTyped(t *testing.T) {
	r := newCodexRig(t)
	r.login(codexLoginBody(time.Now().Add(240 * time.Hour)))
	r.codexConfig()
	r.open(NewTheme(true, nil), 80, 24)
	r.enterOn(rowFast)
	r.wants("Type the full model ID and press Enter.")
	if strings.Contains(r.frame(), "cached") {
		t.Fatalf("the page claims a cached list:\n%s", r.frame())
	}
}

func TestSignInErrorText(t *testing.T) {
	if got := signInFailure(errors.New("fork/exec: " + codexTestSig)); strings.Contains(got, codexTestSig) || !strings.Contains(got, "Couldn't start the Codex CLI") {
		t.Fatalf("start failure = %q", got)
	}
}

func TestChatGPTPlanGoldens(t *testing.T) {
	for _, sc := range []struct {
		name  string
		setup func(r *codexRig)
	}{
		{"chatgpt_providers", func(*codexRig) {}},
		{"chatgpt_signed_in", func(r *codexRig) {
			r.login(codexLoginBody(time.Now().Add(240 * time.Hour)))
			r.codexConfig()
		}},
		{"chatgpt_not_signed_in", func(r *codexRig) { r.codexConfig() }},
	} {
		for _, v := range []struct {
			suffix string
			th     Theme
			w, h   int
		}{
			{"_100x30", NewTheme(false, nil), 100, 30},
			{"_80x24", NewTheme(false, nil), 80, 24},
			{"_plain_80x24", NewTheme(true, nil), 80, 24},
		} {
			t.Run(sc.name+v.suffix, func(t *testing.T) {
				r := newCodexRig(t)
				r.signsIn()
				sc.setup(r)
				r.open(v.th, v.w, v.h)
				got := r.frame()
				path := filepath.Join("testdata", sc.name+v.suffix+".golden")
				if f := flag.Lookup("update").Value.String() == "true"; f {
					if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if got != string(want) {
					t.Errorf("%s\n--- WANT ---\n%s\n--- GOT ---\n%s", path, want, got)
				}
			})
		}
	}
}
