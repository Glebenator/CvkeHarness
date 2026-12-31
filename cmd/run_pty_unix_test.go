//go:build unix

// Tests the interactive run command through a Unix pseudo-terminal.

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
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

type ptySession struct {
	t       *testing.T
	cmd     *exec.Cmd
	tty     *os.File
	mu      sync.Mutex
	out     strings.Builder
	changed chan struct{}
	done    chan struct{}
	exited  chan struct{}
	waitErr error
}

func startREPL(t *testing.T, args ...string) *ptySession {
	t.Helper()
	return startPTY(t, []string{"NO_COLOR=1", "TERM=xterm-256color"}, args...)
}

var ptyParentHome = os.Getenv("HOME")

func requirePrivateHome(t *testing.T) string {
	t.Helper()
	home := os.Getenv("HOME")
	if home == "" || home == ptyParentHome || !chainIsPrivate(home) {
		t.Fatalf("a PTY child needs a private test HOME (call ptyHome or setupCmdHome first); HOME = %q", home)
	}
	return home
}

func envValue(env []string, key string) string {
	v := ""
	for _, kv := range env {
		if k, val, ok := strings.Cut(kv, "="); ok && k == key {
			v = val
		}
	}
	return v
}

func startPTY(t *testing.T, env []string, args ...string) *ptySession {
	t.Helper()
	requirePrivateHome(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	argv, _ := json.Marshal(args)
	cmd := exec.Command(exe, "-test.run=^TestRunREPLHelperProcess$")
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
	s := &ptySession{
		t: t, cmd: cmd, tty: tty,
		changed: make(chan struct{}, 1), done: make(chan struct{}), exited: make(chan struct{}),
	}
	go func() {
		s.waitErr = cmd.Wait()
		close(s.exited)
	}()
	go func() {
		defer close(s.done)
		buf := make([]byte, 4096)
		for {
			n, err := tty.Read(buf)
			if n > 0 {
				s.mu.Lock()
				s.out.Write(buf[:n])
				s.mu.Unlock()
				select {
				case s.changed <- struct{}{}:
				default:
				}
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		select {
		case <-s.exited:
		case <-time.After(time.Minute):
			t.Errorf("the PTY child was not reaped after kill")
		}
		_ = tty.Close()
	})
	return s
}

func (s *ptySession) output() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.String()
}

func (s *ptySession) awaitMatch(what string, match func(string) (string, bool)) (string, error) {
	deadline := time.NewTimer(2 * time.Minute)
	defer deadline.Stop()
	exited := s.exited
	var drain <-chan time.Time
	for {
		if got, ok := match(s.output()); ok {
			return got, nil
		}
		select {
		case <-s.changed:
		case <-s.done:
			if got, ok := match(s.output()); ok {
				return got, nil
			}
			return "", fmt.Errorf("output ended before %s appeared; output so far:\n%s", what, s.output())
		case <-exited:
			exited = nil
			grace := time.NewTimer(2 * time.Second)
			defer grace.Stop()
			drain = grace.C
		case <-drain:
			if got, ok := match(s.output()); ok {
				return got, nil
			}
			return "", fmt.Errorf("the child exited before %s appeared; output so far:\n%s", what, s.output())
		case <-deadline.C:
			return "", fmt.Errorf("timed out waiting for %s; output so far:\n%s", what, s.output())
		}
	}
}

func (s *ptySession) await(want string, n int) error {
	_, err := s.awaitMatch(fmt.Sprintf("%q (x%d)", want, n), func(out string) (string, bool) {
		return want, strings.Count(out, want) >= n
	})
	return err
}

func (s *ptySession) waitFor(want string, n int) {
	s.t.Helper()
	if err := s.await(want, n); err != nil {
		s.t.Fatal(err)
	}
}

func (s *ptySession) waitForAny(wants ...string) string {
	s.t.Helper()
	got, err := s.awaitMatch(fmt.Sprintf("any of %q", wants), func(out string) (string, bool) {
		for _, w := range wants {
			if strings.Contains(out, w) {
				return w, true
			}
		}
		return "", false
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return got
}

func (s *ptySession) send(text string) {
	s.t.Helper()
	if _, err := io.WriteString(s.tty, text); err != nil {
		s.t.Fatal(err)
	}
}

func (s *ptySession) approve() {
	s.t.Helper()
	s.waitFor("Press [a] to approve once", 1)
	for range 12 {
		s.send("a")
		for range 100 {
			if out := s.output(); strings.Contains(out, "Approved.") || strings.Contains(out, "Rejected") {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	s.t.Fatalf("the prompt took no answer; output:\n%s", s.output())
}

func (s *ptySession) exitCode() int {
	s.t.Helper()
	select {
	case <-s.exited:
	case <-time.After(2 * time.Minute):
		s.t.Fatalf("the child did not exit; output:\n%s", s.output())
	}
	var exit *exec.ExitError
	if errors.As(s.waitErr, &exit) {
		return exit.ExitCode()
	}
	if s.waitErr != nil {
		s.t.Fatal(s.waitErr)
	}
	return 0
}

func TestPTYWaitFailsPromptlyWhenChildExits(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a child process on a pseudo-terminal")
	}
	home, _ := ptyHome(t)
	s := startREPL(t, "--no-such-flag")
	got := envValue(s.cmd.Env, "HOME")
	if fi, err := os.Stat(got); got != home || got == ptyParentHome || err != nil || fi.Mode().Perm() != 0o700 || !chainIsPrivate(got) {
		t.Fatalf("child HOME = %q, want the fresh private 0700 %q", got, home)
	}
	start := time.Now()
	err := s.await("never printed", 1)
	if err == nil {
		t.Fatal("await succeeded after the child exited")
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Fatalf("await took %s after the child exited", took)
	}
	if !strings.Contains(err.Error(), "unknown flag: --no-such-flag") {
		t.Fatalf("await error lacks the output so far: %v", err)
	}
	if code := s.exitCode(); code == 0 {
		t.Fatalf("exit code 0 for an unknown flag; output:\n%s", s.output())
	}
}

func TestRunREPLOnPTY(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a child process on a pseudo-terminal")
	}
	chat := &replChat{}
	srv := httptest.NewServer(chat)
	t.Cleanup(srv.Close)
	_, work := setupRunHome(t, srv, "")

	s := startREPL(t, "run", "--workdir", work)
	s.waitFor("› ", 1)
	s.send("first\r")
	s.waitFor("answer-one", 1)
	s.waitFor("› ", 2)

	s.send("second\r")
	s.waitFor("partial-two", 1)
	s.send("\x03")
	s.waitFor("cancelling the turn", 1)
	s.waitFor("› ", 3)

	s.send("third\r")
	s.waitFor("answer-three", 1)
	s.waitFor("› ", 4)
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

	s.send("\x04")
	if code := s.exitCode(); code != 0 {
		t.Fatalf("EOF exit code %d; output:\n%s", code, s.output())
	}

	s = startREPL(t, "run", "--workdir", work)
	s.waitFor("› ", 1)
	s.send("/exit\r")
	if code := s.exitCode(); code != 0 {
		t.Fatalf("/exit exit code %d; output:\n%s", code, s.output())
	}
}
