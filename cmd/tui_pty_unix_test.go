//go:build unix

// Tests TUI startup and connection repair end to end on a Unix pseudo-terminal.

package cmd

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/glebenator/cvkeharness/config"
)

const (
	ptyDown  = "\x1b[B"
	ptyUp    = "\x1b[A"
	ptyEnter = "\r"
	ptyTab   = "\t"
	ptyCtrlU = "\x15"
)

func ptyHome(t *testing.T) (home, cfgDir string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if !chainIsPrivate(home) {
		var err error
		home, err = os.MkdirTemp(os.Getenv("HOME"), ".cvke-pty-*")
		if err != nil {
			t.Skipf("no private home for the PTY test: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
		if !chainIsPrivate(home) {
			t.Skip("neither the temp dir nor the home directory has a private ancestor chain")
		}
	}
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home, filepath.Join(home, config.DirName)
}

func startTUIOnPTY(t *testing.T, home string) *ptySession {
	t.Helper()
	if testing.Short() {
		t.Skip("starts a child process on a pseudo-terminal")
	}
	env := []string{
		"TERM=xterm-256color", "NO_COLOR=1", "COLORFGBG",
		"CODEX_HOME=" + filepath.Join(home, ".codex"),
		"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY",
		tuiNoHostProbesEnv + "=1",
	}
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	s := startPTY(t, env, "tui", "--workdir", work)
	if err := pty.Setsize(s.tty, &pty.Winsize{Rows: 30, Cols: 100}); err != nil {
		t.Skipf("cannot size the pseudo-terminal: %v", err)
	}
	return s
}

func writePTYConfig(t *testing.T, cfgDir, body string) {
	t.Helper()
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func quitTUI(t *testing.T, s *ptySession) {
	t.Helper()
	s.send("\x03")
	if code := s.exitCode(); code != 0 {
		t.Fatalf("tui exited %d; output:\n%s", code, s.output())
	}
}

func TestTUIStartsWithNoConfig(t *testing.T) {
	home, cfgDir := ptyHome(t)
	s := startTUIOnPTY(t, home)
	s.waitFor("Connect a model to start", 1)
	s.waitFor("Connect a model", 1)
	quitTUI(t, s)
	if _, err := os.Stat(config.PathIn(cfgDir)); !os.IsNotExist(err) {
		t.Fatalf("starting without a config wrote %s (stat err = %v)", config.PathIn(cfgDir), err)
	}
}

func TestTUIStartsWithBrokenConfig(t *testing.T) {
	home, cfgDir := ptyHome(t)
	writePTYConfig(t, cfgDir, `version: 2
connections:
  g:
    provider: gemini
models:
  primary:
    connection: g
    model: gemini-pro
`)
	s := startTUIOnPTY(t, home)
	s.waitFor("Can't connect", 1)
	s.waitFor("Fix connection", 1)
	s.send(ptyTab)
	s.waitFor("[2 Approvals]", 1)
	s.send("c")
	s.waitFor("Config > Connection", 1)
	s.waitFor("Not supported", 1)
	s.waitFor("Save changes", 1)
	quitTUI(t, s)
}

func TestTUIStartsWithCodexConfig(t *testing.T) {
	home, cfgDir := ptyHome(t)
	writePTYConfig(t, cfgDir, `version: 2
connections:
  codex:
    provider: codex
models:
  primary:
    connection: codex
    model: gpt-5-codex
`)
	s := startTUIOnPTY(t, home)
	s.waitFor("[1 Chat]", 1)
	if s.waitForAny("Ask something...", "Can't connect") == "Ask something..." {
		s.send("hi")
		s.send(ptyEnter)
		s.waitFor("codex login", 1)
	}
	if strings.Contains(s.output(), "operational memory") {
		t.Fatalf("Chat shows the memory notice:\n%s", s.output())
	}
	s.send(ptyTab)
	s.waitFor("[2 Approvals]", 1)
	mark := len(s.output())
	s.send("c")
	s.waitFor("Config > Connection", 1)
	s.waitFor("ChatGPT plan", 1)
	s.waitFor("Not signed in", 1)
	s.waitFor("Save changes", 1)
	page := s.output()[mark:]
	for _, editor := range []string{"API key", "Base URL"} {
		if strings.Contains(page, editor) {
			t.Fatalf("codex connection page offers a %s row:\n%s", editor, page)
		}
	}
	quitTUI(t, s)
}

func TestTUISignsInWithCodexCLI(t *testing.T) {
	home, cfgDir := ptyHome(t)
	exp := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(240*time.Hour).Unix())))
	token := "e30." + exp + ".CVKE-PTY-FAKE-CODEX-SIG-t5Wq"
	codexHome, bin := filepath.Join(home, ".codex"), filepath.Join(home, "bin")
	for _, dir := range []string{codexHome, bin} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script := "#!/bin/sh\n[ -t 0 ] && [ -t 1 ] && [ \"$*\" = login ] || exit 9\n" +
		"echo FAKE-CODEX-READY\nread answer\n[ \"$answer\" = yes ] || exit 3\n" +
		"umask 077\necho '{\"tokens\":{\"access_token\":\"" + token + "\"}}' >\"$CODEX_HOME/auth.json\"\n"
	if err := os.WriteFile(filepath.Join(bin, "codex"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	s := startTUIOnPTY(t, home)
	s.waitFor("Connect a model to start", 1)
	s.send(ptyEnter)
	s.waitFor("> ChatGPT plan", 1)
	s.send(ptyEnter)
	s.waitFor("Press Enter to sign in", 1)
	s.send(ptyEnter)
	s.waitFor("FAKE-CODEX-READY", 1)
	s.send("\x03")
	s.waitFor("Sign-in was cancelled.", 1)
	s.send(ptyEnter)
	s.waitFor("FAKE-CODEX-READY", 2)
	s.send("yes\r")
	s.waitFor("Signed in with ChatGPT.", 1)
	s.send(ptyEnter)
	s.waitFor("Type the full model ID", 1)
	s.send("gpt-pty")
	s.send(ptyEnter)
	s.send(ptyDown + ptyDown + ptyDown)
	s.send(ptyEnter)
	s.waitFor("Saved, not checked", 1)
	quitTUI(t, s)
	if strings.Contains(s.output(), "CVKE-PTY-FAKE") {
		t.Fatal("the terminal shows the token")
	}
	saved, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	conn := saved.Connections[saved.Models.Primary.Connection]
	if conn.Provider != config.ProviderCodex || !conn.APIKey.IsZero() || conn.BaseURL != "" || saved.Models.Primary.Model != "gpt-pty" {
		t.Fatalf("saved connection = %+v, models = %+v", conn, saved.Models)
	}
}

type ptyLMStudio struct {
	chat replChat
}

func (f *ptyLMStudio) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":[{"id":"pty-local-model"}]}`)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions":
		f.chat.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func TestTUIRepairAndSend(t *testing.T) {
	fake := &ptyLMStudio{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	home, cfgDir := ptyHome(t)

	start := time.Now()
	s := startTUIOnPTY(t, home)
	s.waitFor("Connect a model to start", 1)
	s.send(ptyEnter)
	s.waitFor("Config > Connection", 1)
	s.waitFor("LM Studio", 1)
	for range 4 {
		s.send(ptyDown)
	}
	s.send(ptyEnter)
	s.waitFor("Base URL", 1)
	s.send(ptyUp)
	s.send(ptyEnter)
	s.send(ptyCtrlU)
	s.send(srv.URL + "/v1")
	s.send(ptyEnter)
	s.waitFor(srv.URL+"/v1", 1)
	s.send(ptyDown)
	s.send(ptyEnter)
	s.waitFor("pty-local-model", 1)
	s.send(ptyEnter)
	s.send(ptyDown)
	s.send(ptyDown)
	s.send(ptyDown)
	s.send(ptyEnter)
	s.waitFor("Saved. Chat is ready.", 1)
	s.send("1")
	s.waitFor("Ask something...", 1)
	s.send("hi")
	s.send(ptyEnter)
	s.waitFor("answer-one", 1)
	s.waitFor("ok: Working", 1)
	t.Logf("repair and send took %s", time.Since(start).Round(time.Millisecond))
	if strings.Contains(s.output(), "operational memory") {
		t.Fatalf("Chat shows the memory notice:\n%s", s.output())
	}
	quitTUI(t, s)

	if body := fake.chat.body(0); body == nil || body["model"] != "pty-local-model" {
		t.Fatalf("chat request = %v", body)
	}
	saved, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	conn := saved.Connections[saved.Models.Primary.Connection]
	if conn.Provider != "lmstudio" || conn.BaseURL != srv.URL+"/v1" || saved.Models.Primary.Model != "pty-local-model" {
		t.Fatalf("saved connection = %+v, models = %+v", conn, saved.Models)
	}
}

// Exercise raw CSI sequences through Bubble Tea, without a running Ollama server.
func TestTUIArrowsOnPTY(t *testing.T) {
	home, dir := ptyHome(t)
	writePTYConfig(t, dir, `version: 2
connections:
  local:
    provider: ollama
models:
  primary:
    connection: local
    model: lab:latest
`)
	s := startTUIOnPTY(t, home)
	s.waitFor("Quick starts", 1)
	s.send("\x1b[C")
	s.waitFor("[2 Approvals]", 1)
	s.send("\x1b[D")
	s.waitFor("[1 Chat]", 2)
	s.send(ptyDown + ptyDown)
	s.waitFor("> Containers", 1)
	s.send(ptyEnter)
	s.waitFor("Inspect Docker containers", 1)
	s.send("\x1b[D" + "x")
	s.waitFor("changesx.", 1)
	quitTUI(t, s)
}
