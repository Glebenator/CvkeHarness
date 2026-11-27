//go:build unix

package cmd

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"
)

// TestRunREPLHelperProcess is the child of TestRunREPLOnPTY: it runs the
// command tree on the pseudo-terminal it was started on.
func TestRunREPLHelperProcess(t *testing.T) {
	if os.Getenv("CVKE_RUN_HELPER") != "1" {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv("CVKE_RUN_HELPER_ARGS")), &args); err != nil {
		os.Exit(99)
	}
	rootCmd.SetArgs(args)
	os.Exit(Execute())
}

// replChat answers the REPL's requests: the first completes, the second
// streams a partial answer and then waits to be cancelled, later ones
// complete and are recorded.
type replChat struct {
	mu     sync.Mutex
	bodies []map[string]any
}

func (c *replChat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	c.mu.Lock()
	c.bodies = append(c.bodies, body)
	n := len(c.bodies)
	c.mu.Unlock()
	w.Header().Set("Content-Type", "text/event-stream")
	switch n {
	case 1:
		_, _ = io.WriteString(w, sseText("answer-one\n"))
	case 2:
		_, _ = io.WriteString(w, sseChunk(map[string]any{"role": "assistant", "content": "partial-two\n"}, ""))
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	default:
		_, _ = io.WriteString(w, sseText("answer-three\n"))
	}
}

func (c *replChat) body(i int) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	if i >= len(c.bodies) {
		return nil
	}
	return c.bodies[i]
}

// ptySession drives one child on a pseudo-terminal.
type ptySession struct {
	t    *testing.T
	cmd  *exec.Cmd
	tty  *os.File
	mu   sync.Mutex
	out  strings.Builder
	done chan struct{}
}

// startREPL runs the command tree on a pseudo-terminal that, like a real
// terminal emulator, advertises a normal TERM. It transports bytes but never
// answers terminal queries; no command may need it to.
func startREPL(t *testing.T, args ...string) *ptySession {
	t.Helper()
	return startPTY(t, []string{"NO_COLOR=1", "TERM=xterm-256color"}, args...)
}

func startPTY(t *testing.T, env []string, args ...string) *ptySession {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	argv, _ := json.Marshal(args)
	cmd := exec.Command(exe, "-test.run=^TestRunREPLHelperProcess$")
	// env entries override inherited ones; a bare KEY removes it.
	override := map[string]bool{}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		override[k] = true
	}
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); !override[k] {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "CVKE_RUN_HELPER=1", "CVKE_RUN_HELPER_ARGS="+string(argv))
	for _, kv := range env {
		if strings.Contains(kv, "=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	tty, err := pty.Start(cmd)
	if err != nil {
		t.Skipf("pty unavailable: %v", err)
	}
	s := &ptySession{t: t, cmd: cmd, tty: tty, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		buf := make([]byte, 4096)
		for {
			n, err := tty.Read(buf)
			s.mu.Lock()
			s.out.Write(buf[:n])
			s.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = tty.Close()
	})
	return s
}

func (s *ptySession) output() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.String()
}

// waitFor waits until want occurs at least n times in the output.
func (s *ptySession) waitFor(want string, n int) {
	s.t.Helper()
	deadline := time.Now().Add(2 * time.Minute) // hang guard: returns on the first match
	for time.Now().Before(deadline) {
		if strings.Count(s.output(), want) >= n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.t.Fatalf("timed out waiting for %q (x%d); output so far:\n%s", want, n, s.output())
}

func (s *ptySession) send(text string) {
	s.t.Helper()
	if _, err := io.WriteString(s.tty, text); err != nil {
		s.t.Fatal(err)
	}
}

func (s *ptySession) exitCode() int {
	s.t.Helper()
	waited := make(chan error, 1)
	go func() { waited <- s.cmd.Wait() }()
	select {
	case err := <-waited:
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		if err != nil {
			s.t.Fatal(err)
		}
		return 0
	case <-time.After(2 * time.Minute):
		s.t.Fatalf("the REPL did not exit; output:\n%s", s.output())
		return -1
	}
}

func TestRunREPLOnPTY(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a child process on a pseudo-terminal")
	}
	chat := &replChat{}
	srv := httptest.NewServer(chat)
	// Registered first, so it runs after the children are killed.
	t.Cleanup(srv.Close)
	_, work := setupRunHome(t, srv, "")

	s := startREPL(t, "run", "--workdir", work)
	s.waitFor("› ", 1)
	s.send("first\r")
	s.waitFor("answer-one", 1)
	s.waitFor("› ", 2)

	// Ctrl-C while the answer streams cancels the turn, not the session.
	s.send("second\r")
	s.waitFor("partial-two", 1)
	s.send("\x03")
	s.waitFor("cancelling the turn", 1)
	s.waitFor("› ", 3)

	s.send("third\r")
	s.waitFor("answer-three", 1)
	s.waitFor("› ", 4)
	// The next request carries the completed history, including the
	// cancelled turn's prompt.
	var seen []string
	if body := chat.body(2); body != nil {
		msgs, _ := body["messages"].([]any)
		for _, m := range msgs {
			mm, _ := m.(map[string]any)
			content, _ := mm["content"].(string)
			seen = append(seen, mm["role"].(string)+":"+strings.TrimSpace(content))
		}
	}
	joined := strings.Join(seen, "|")
	for _, want := range []string{"user:first", "assistant:answer-one", "user:second", "user:third"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("third request lacks %q: %v", want, seen)
		}
	}
	if i, j := strings.Index(joined, "user:first"), strings.Index(joined, "user:third"); i > j {
		t.Fatalf("history out of order: %v", seen)
	}

	// Ctrl-D on an empty line leaves with status 0.
	s.send("\x04")
	if code := s.exitCode(); code != 0 {
		t.Fatalf("EOF exit code %d; output:\n%s", code, s.output())
	}

	// So does /exit.
	s = startREPL(t, "run", "--workdir", work)
	s.waitFor("› ", 1)
	s.send("/exit\r")
	if code := s.exitCode(); code != 0 {
		t.Fatalf("/exit exit code %d; output:\n%s", code, s.output())
	}
}
