package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
)

// fakeChat is a scripted OpenAI-compatible /chat/completions server: the
// n-th request gets replies[n] (an SSE body) and is recorded.
type fakeChat struct {
	mu      sync.Mutex
	replies []func(body map[string]any) string
	bodies  []map[string]any
	auth    []string
}

func (f *fakeChat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/chat/completions" {
		http.NotFound(w, r)
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	i := len(f.bodies)
	f.bodies = append(f.bodies, body)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.mu.Unlock()
	if i >= len(f.replies) {
		http.Error(w, "no more scripted replies", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = io.WriteString(w, f.replies[i](body))
}

func sseChunk(delta map[string]any, finish string) string {
	choice := map[string]any{"index": 0, "delta": delta, "finish_reason": nil}
	if finish != "" {
		choice["finish_reason"] = finish
	}
	data, _ := json.Marshal(map[string]any{"id": "c", "object": "chat.completion.chunk", "model": "test-model", "choices": []any{choice}})
	return "data: " + string(data) + "\n\n"
}

func sseText(text string) string {
	return sseChunk(map[string]any{"role": "assistant", "content": text}, "") + sseChunk(map[string]any{}, "stop") + "data: [DONE]\n\n"
}

func sseToolCall(id, name, args string) string {
	call := map[string]any{"index": 0, "id": id, "type": "function", "function": map[string]any{"name": name, "arguments": args}}
	return sseChunk(map[string]any{"role": "assistant", "tool_calls": []any{call}}, "") + sseChunk(map[string]any{}, "tool_calls") + "data: [DONE]\n\n"
}

// lastToolContent returns the content of the last tool message in body.
func lastToolContent(body map[string]any) string {
	msgs, _ := body["messages"].([]any)
	for i := len(msgs) - 1; i >= 0; i-- {
		m, _ := msgs[i].(map[string]any)
		if m["role"] == "tool" {
			s, _ := m["content"].(string)
			return s
		}
	}
	return ""
}

type availableRunner struct{}

func (availableRunner) Status() sandbox.Status {
	return sandbox.Status{Available: true, Mechanism: "testbox"}
}

func (availableRunner) Prepare(ctx context.Context, spec sandbox.Spec) (*sandbox.Prepared, error) {
	cmd := exec.CommandContext(ctx, spec.Argv[0], spec.Argv[1:]...)
	cmd.Dir, cmd.Env = spec.Dir, spec.Env
	return &sandbox.Prepared{Cmd: cmd, Cleanup: func() {}}, nil
}

const runTestKey = "sk-run-test-key-must-never-print-7f3a9c"

// setupRunHome writes a trusted temp-home config pointing at srv.
func setupRunHome(t *testing.T, srv *httptest.Server, extra string) (home, work string) {
	t.Helper()
	home, cfgDir := setupCmdHome(t)
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CVKE_RUN_TEST_KEY", runTestKey)
	cfg := fmt.Sprintf(`version: 2
connections:
  main:
    provider: openai
    base_url: %s/v1
    api_key: env://CVKE_RUN_TEST_KEY
models:
  primary:
    connection: main
    model: test-model
security:
  version: 2
  profile: reasonable
%s`, srv.URL, extra)
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	work = filepath.Join(home, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	prev := newSandboxRunner
	newSandboxRunner = func() sandbox.Runner { return availableRunner{} }
	t.Cleanup(func() { newSandboxRunner = prev })
	return home, work
}

func runWithStdin(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	rootCmd.SetIn(strings.NewReader(stdin))
	t.Cleanup(func() { rootCmd.SetIn(nil) })
	return runRootCmd(t, args...)
}

func TestRunCommandOneShot(t *testing.T) {
	chat := &fakeChat{}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	_, work := setupRunHome(t, srv, "")
	if err := os.WriteFile(filepath.Join(work, "notes.txt"), []byte("disk is 91% full \x1b]0;evil-title\x07\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var toolSeen string
	chat.replies = []func(map[string]any) string{
		func(map[string]any) string { return sseToolCall("call_1", "file_read", `{"path":"notes.txt"}`) },
		func(body map[string]any) string {
			toolSeen = lastToolContent(body)
			return sseText("The notes say the disk is 91% full.\nKey: " + runTestKey + " \x1b]0;pwned\x07\x1b[2J done\n")
		},
	}
	code, stdout, stderr := runWithStdin(t, "", "run", "--workdir", work, "what do my notes say?")
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if !strings.Contains(toolSeen, "[tool_result") || !strings.Contains(toolSeen, "disk is 91% full") || !strings.Contains(toolSeen, "untrusted=true") {
		t.Fatalf("tool result sent to the model: %q", toolSeen)
	}
	if !strings.Contains(stdout, "The notes say the disk is 91% full.") || !strings.Contains(stdout, "done") {
		t.Fatalf("stdout: %q", stdout)
	}
	for name, s := range map[string]string{"stdout": stdout, "stderr": stderr} {
		if strings.Contains(s, runTestKey) || strings.ContainsRune(s, '\x1b') || strings.ContainsRune(s, '\x07') {
			t.Fatalf("%s carries a secret or a terminal escape: %q", name, s)
		}
	}
	for _, want := range []string{"cvkeharness run · host", "sandbox testbox", "profile reasonable", "model test-model",
		"stdin is not a terminal", "→ file_read", "✓ "} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	if len(chat.auth) != 2 || chat.auth[0] != "Bearer "+runTestKey {
		t.Fatalf("authorization: %v", len(chat.auth))
	}
}

func TestRunCommandApprovalsNeverAutoApproved(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"non-interactive", nil, "input is not a terminal"},
		{"unattended", []string{"--unattended"}, "queued for operator approval"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chat := &fakeChat{}
			srv := httptest.NewServer(chat)
			defer srv.Close()
			_, work := setupRunHome(t, srv, "")
			victim := filepath.Join(work, "keep.txt")
			if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			var told string
			chat.replies = []func(map[string]any) string{
				func(map[string]any) string { return sseToolCall("call_1", "shell", `{"command":"rm keep.txt"}`) },
				func(body map[string]any) string { told = lastToolContent(body); return sseText("ok\n") },
			}
			args := append([]string{"run", "--workdir", work}, tc.flags...)
			code, stdout, stderr := runWithStdin(t, "", append(args, "delete keep.txt")...)
			if code != 0 {
				t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
			}
			if _, err := os.Stat(victim); err != nil {
				t.Fatalf("file removed without approval: %v", err)
			}
			if !strings.Contains(stderr, tc.want) || !strings.Contains(told, "not run") {
				t.Fatalf("stderr: %s\nmodel told: %s", stderr, told)
			}
		})
	}
}

func TestRunCommandPromptSources(t *testing.T) {
	chat := &fakeChat{}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	_, work := setupRunHome(t, srv, "")
	prompt := filepath.Join(work, "task.txt")
	if err := os.WriteFile(prompt, []byte("from the file"), 0o600); err != nil {
		t.Fatal(err)
	}
	chat.replies = []func(map[string]any) string{
		func(map[string]any) string { return sseText("one\n") },
		func(map[string]any) string { return sseText("two\n") },
	}
	if code, out, errOut := runWithStdin(t, "", "run", "--workdir", work, "--file", prompt); code != 0 || !strings.Contains(out, "one") {
		t.Fatalf("--file: %d %q %q", code, out, errOut)
	}
	if code, out, errOut := runWithStdin(t, "from stdin\n", "run", "--workdir", work); code != 0 || !strings.Contains(out, "two") {
		t.Fatalf("stdin: %d %q %q", code, out, errOut)
	}
	userText := func(body map[string]any) string {
		msgs := body["messages"].([]any)
		return msgs[len(msgs)-1].(map[string]any)["content"].(string)
	}
	if userText(chat.bodies[0]) != "from the file" || userText(chat.bodies[1]) != "from stdin\n" {
		t.Fatalf("prompts: %q %q", userText(chat.bodies[0]), userText(chat.bodies[1]))
	}
}

func TestRunCommandUsageAndErrors(t *testing.T) {
	chat := &fakeChat{}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	_, work := setupRunHome(t, srv, "")
	for _, args := range [][]string{
		{"run", "a", "b"},
		{"run", "--bogus", "x"},
		{"run", "--workdir", work},
		{"run", "--file", filepath.Join(work, "missing.txt")},
		{"run", "--max-steps", "0", "x"},
		{"run", "--workdir", filepath.Join(work, "nope"), "x"},
	} {
		if code, _, errOut := runWithStdin(t, "", args...); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d (%s)", args, code, ExitUsage, errOut)
		}
	}
	// The model endpoint failing is an error with a next step.
	code, _, errOut := runWithStdin(t, "", "run", "--workdir", work, "hello")
	if code != ExitError || !strings.Contains(errOut, "cvkeharness doctor") {
		t.Fatalf("model failure: %d %s", code, errOut)
	}
	// Step limit.
	chat.replies = []func(map[string]any) string{
		func(map[string]any) string { return sseToolCall("c1", "file_search", `{"pattern":"*.txt"}`) },
	}
	chat.bodies = nil
	code, _, errOut = runWithStdin(t, "", "run", "--workdir", work, "--max-steps", "1", "loop")
	if code != ExitError || !strings.Contains(errOut, "raise --max-steps") {
		t.Fatalf("step limit: %d %s", code, errOut)
	}
}

func TestRunCommandWithoutConfig(t *testing.T) {
	setupCmdHome(t)
	code, _, errOut := runWithStdin(t, "", "run", "hello")
	if code != ExitError || !strings.Contains(errOut, "cvkeharness config init") {
		t.Fatalf("missing config: %d %s", code, errOut)
	}
}

func TestRendererSanitizesEverything(t *testing.T) {
	var out, errOut bytes.Buffer
	r := newRenderer(&out, &errOut)
	esc := "\x1b]8;;http://evil\x07link\x1b]8;;\x07\x1b[31m\u202e"
	r.OnEvent(agent.Event{Kind: agent.EventText, Text: "answer " + esc})
	r.OnEvent(agent.Event{Kind: agent.EventToolStarted, Tool: &agent.ToolEvent{Name: "shell", Summary: "ls " + esc, Confinement: "confined"}})
	r.OnEvent(agent.Event{Kind: agent.EventToolFinished, Tool: &agent.ToolEvent{Name: "shell", Status: agent.ToolOK, Lines: 42, Taint: "web:" + esc}})
	r.OnEvent(agent.Event{Kind: agent.EventToolFinished, Tool: &agent.ToolEvent{Name: "shell", Status: agent.ToolDenied, Detail: "raw device " + esc + "\nforged line"}})
	r.OnEvent(agent.Event{Kind: agent.EventNotice, Text: "notice " + esc})
	r.finish()
	for name, s := range map[string]string{"stdout": out.String(), "stderr": errOut.String()} {
		if strings.ContainsAny(s, "\x1b\x07\u202e") {
			t.Fatalf("%s carries an escape: %q", name, s)
		}
	}
	got := errOut.String()
	for _, want := range []string{"→ shell: ls link (confined)", "✓ 42 lines", "✗ denied by policy: raw device link forged line", "! notice link"} {
		if !strings.Contains(got, want) {
			t.Fatalf("stderr lacks %q:\n%s", want, got)
		}
	}
	if !strings.HasPrefix(out.String(), "answer link") || !strings.HasSuffix(out.String(), "\n") {
		t.Fatalf("stdout: %q", out.String())
	}
}
