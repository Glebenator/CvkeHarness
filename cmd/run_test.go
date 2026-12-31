// Tests command-line agent sessions with fake provider responses and tool runners.

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/memory"
	"github.com/glebenator/cvkeharness/provider"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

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

func TestRunConfiguredTargetAddsScopedMemoryReference(t *testing.T) {
	chat := &fakeChat{replies: []func(map[string]any) string{func(map[string]any) string { return sseText("ok") }}}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	home, work := setupRunHome(t, srv, "target: {id: lab, environment: staging}\n")
	ctx := t.Context()
	db, err := state.Open(filepath.Join(home, config.DirName, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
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
	for _, target := range []memory.Target{
		{ID: "lab", Environment: "staging", Label: "Lab"},
		{ID: "other", Environment: "prod", Label: "Other"},
	} {
		if err := mem.AddTarget(ctx, target); err != nil {
			t.Fatal(err)
		}
		_, err := mem.Remember(ctx, memory.WriteRequest{
			Target: memory.TargetRef{ID: target.ID, Environment: target.Environment},
			Kind:   memory.Fact, Text: "fixture record for " + target.ID, Provenance: memory.Provenance{Source: memory.Operator},
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	code, _, stderr := runWithStdin(t, "", "run", "--workdir", work, "recall")
	if code != 0 || strings.Contains(stderr, "memory is disabled") {
		t.Fatalf("run = %d, %s", code, stderr)
	}
	chat.mu.Lock()
	defer chat.mu.Unlock()
	if len(chat.bodies) != 1 {
		t.Fatalf("model requests = %d", len(chat.bodies))
	}
	req, err := json.Marshal(chat.bodies[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(req, []byte("fixture record for lab")) || bytes.Contains(req, []byte("fixture record for other")) ||
		!bytes.Contains(req, []byte("[operational_memory ")) || !bytes.Contains(req, []byte(tools.MemoryRecallName)) {
		t.Fatalf("target memory missing or leaking across targets: %s", req)
	}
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

type fakeRestart struct {
	mu   sync.Mutex
	runs int
}

func (*fakeRestart) Name() string            { return "restart_demo" }
func (*fakeRestart) Description() string     { return "Restart the demo service." }
func (*fakeRestart) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (*fakeRestart) Effects(json.RawMessage) ([]sp.Effect, error) {
	return []sp.Effect{{Setting: sp.SettingServiceChanges, Target: "demo.service"}}, nil
}
func (f *fakeRestart) Run(context.Context, json.RawMessage) (tools.Result, error) {
	f.mu.Lock()
	f.runs++
	f.mu.Unlock()
	return tools.Result{Output: "restarted"}, nil
}

func withExtraTools(t *testing.T, extra ...tools.Tool) {
	t.Helper()
	prev := newRegistry
	newRegistry = func(ctx context.Context, cfg tools.DefaultsConfig) (*tools.Registry, error) {
		reg, err := prev(ctx, cfg)
		if err != nil {
			return nil, err
		}
		for _, tool := range extra {
			if err := reg.Register(tool); err != nil {
				return nil, err
			}
		}
		return reg, nil
	}
	t.Cleanup(func() { newRegistry = prev })
}

func TestRunCommandApprovalsNeverAutoApproved(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"non-interactive", nil, "Skipped. Approval requires a terminal."},
		{"unattended", []string{"--unattended"}, "Skipped. This action requires approval."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chat := &fakeChat{}
			srv := httptest.NewServer(chat)
			defer srv.Close()
			_, work := setupRunHome(t, srv, "")
			restart := &fakeRestart{}
			withExtraTools(t, restart)
			var told string
			chat.replies = []func(map[string]any) string{
				func(map[string]any) string { return sseToolCall("call_1", "restart_demo", `{}`) },
				func(body map[string]any) string { told = lastToolContent(body); return sseText("ok\n") },
			}
			args := append([]string{"run", "--workdir", work}, tc.flags...)
			code, stdout, stderr := runWithStdin(t, "", append(args, "restart the demo")...)
			if code != 0 {
				t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
			}
			if restart.runs != 0 {
				t.Fatal("the action ran without approval")
			}
			if !strings.Contains(stderr, tc.want) || !strings.Contains(told, "not run") {
				t.Fatalf("stderr: %s\nmodel told: %s", stderr, told)
			}
			if strings.Contains(stderr, "queued for") || strings.Contains(told, "queued for") {
				t.Fatalf("claims something was queued:\n%s\n%s", stderr, told)
			}
		})
	}
}

func TestRunCommandRendersFailedResult(t *testing.T) {
	r := newRenderer(&bytes.Buffer{}, &bytes.Buffer{})
	got := r.finishedLine(&agent.ToolEvent{Status: agent.ToolFailed, Detail: "exit status 1", Lines: 3})
	if got != "✗ exit status 1 · 3 lines" {
		t.Fatalf("failed line: %q", got)
	}
	if got := r.finishedLine(&agent.ToolEvent{Status: agent.ToolCrashed}); !strings.Contains(got, "outcome is unknown") {
		t.Fatalf("crashed line: %q", got)
	}
}

func TestRunCommandTruncatedAnswerFails(t *testing.T) {
	chat := &fakeChat{}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	_, work := setupRunHome(t, srv, "")
	chat.replies = []func(map[string]any) string{func(map[string]any) string {
		return sseChunk(map[string]any{"role": "assistant", "content": "The answer is"}, "") + sseChunk(map[string]any{}, "length") + "data: [DONE]\n\n"
	}}
	code, stdout, stderr := runWithStdin(t, "", "run", "--workdir", work, "explain")
	if code == 0 || !strings.Contains(stderr, "The model's answer was cut off at the output limit") || !strings.Contains(stdout, "The answer is") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
}

func TestRunCommandProviderErrors(t *testing.T) {
	for _, tc := range []struct {
		status   int
		body     string
		want     string
		hint     bool
		mustNot  string
		attempts int
	}{
		{500, "<html><body><h1>Internal Server Error</h1></body></html>", "The model provider returned HTTP 500 after 3 attempts.", false, "<html", 3},
		{401, `{"error":{"message":"invalid api key"}}`, "The model provider returned HTTP 401.", true, "", 1},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			var mu sync.Mutex
			attempts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				attempts++
				mu.Unlock()
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			_, work := setupRunHome(t, srv, "")
			code, _, stderr := runWithStdin(t, "", "run", "--workdir", work, "hello")
			if code != ExitError || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			if tc.mustNot != "" && strings.Contains(stderr, tc.mustNot) {
				t.Fatalf("error body dumped: %s", stderr)
			}
			if hinted := strings.Contains(stderr, "cvkeharness doctor"); hinted != tc.hint {
				t.Fatalf("setup hint %v, want %v: %s", hinted, tc.hint, stderr)
			}
			if attempts != tc.attempts {
				t.Fatalf("attempts %d, want %d", attempts, tc.attempts)
			}
		})
	}
}

func TestRunCommandSessionChecks(t *testing.T) {
	chat := &fakeChat{}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	home, work := setupRunHome(t, srv, "env_passthrough:\n  - DOCKER_HOST\n")
	chat.replies = []func(map[string]any) string{func(map[string]any) string { return sseText("ok\n") }}
	code, _, stderr := runWithStdin(t, "", "run", "--workdir", work, "hello")
	if code != 0 || !strings.Contains(stderr, "! env_passthrough: DOCKER_HOST") {
		t.Fatalf("passthrough warning: %d %s", code, stderr)
	}
	if host, _ := os.Hostname(); host != "" && !strings.Contains(stderr, "host "+host) {
		t.Fatalf("header names another host: %s", stderr)
	}
	ssh := filepath.Join(home, ".ssh")
	if err := os.Mkdir(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runWithStdin(t, "", "run", "--workdir", ssh, "hello")
	if code != ExitUsage || !strings.Contains(stderr, "protected location") {
		t.Fatalf("protected workdir: %d %s", code, stderr)
	}
	code, _, stderr = runWithStdin(t, "", "run", "--workdir", filepath.Join(work, "nope-"+runTestKey+"\x1b]0;x\x07"), "hello")
	if code != ExitUsage || strings.Contains(stderr, runTestKey) || strings.ContainsRune(stderr, '\x1b') {
		t.Fatalf("root error: %d %q", code, stderr)
	}
}

func TestRunCommandNotReadyCreatesNoState(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := `version: 2
connections:
  main:
    provider: openai
models:
  primary:
    connection: main
    model: some-model
security:
  version: 2
  profile: reasonable
`
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runWithStdin(t, "", "run", "hello")
	if code != ExitError || !strings.Contains(stderr, "api_key") {
		t.Fatalf("not ready: %d %s", code, stderr)
	}
	for _, name := range []string{"state.db", "grant.key"} {
		if _, err := os.Stat(filepath.Join(cfgDir, name)); err == nil {
			t.Fatalf("%s created for a configuration that is not ready", name)
		}
	}
}

func TestSessionNeedsReviewerOnlyUnderAuto(t *testing.T) {
	srv := httptest.NewServer(&fakeChat{})
	defer srv.Close()
	_, work := setupRunHome(t, srv, "")
	const unset = "CVKE_UNSET_REVIEWER_KEY"
	for name, key := range map[string]config.SecretRef{"no key": "", "unset key": "env://" + unset} {
		for _, profile := range []sp.Profile{sp.ProfileAuto, sp.ProfileReasonable} {
			t.Run(name+" "+string(profile), func(t *testing.T) {
				cfg, err := config.Load()
				if err != nil {
					t.Fatal(err)
				}
				cfg.Connections["judge"] = config.Connection{Provider: "anthropic", APIKey: key}
				cfg.Models.Reviewer = config.ModelBinding{Connection: "judge", Model: "judge"}
				cfg.Security = &sp.Selection{Version: sp.SchemaVersion, Profile: profile}
				s, err := openAgentSession(t.Context(), cfg, sessionOptions{workDir: work, maxSteps: 1, broker: approval.NewDeferredBroker()})
				if s != nil {
					defer s.close()
				}
				if profile == sp.ProfileReasonable {
					if err != nil {
						t.Fatalf("reasonable did not start: %v", err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "reviewer model") {
					t.Fatalf("auto: %v, want an error that names the reviewer model", err)
				}
			})
		}
	}
}

func TestAutoSessionHasAReviewer(t *testing.T) {
	srv := httptest.NewServer(&fakeChat{})
	defer srv.Close()
	_, work := setupRunHome(t, srv, "")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Security = &sp.Selection{Version: sp.SchemaVersion, Profile: sp.ProfileAuto}
	s, err := openAgentSession(t.Context(), cfg, sessionOptions{workDir: work, maxSteps: 1, broker: approval.NewDeferredBroker()})
	if err != nil {
		t.Fatal(err)
	}
	s.close()
}

func TestRunWithoutTerminalSkipsTheReviewer(t *testing.T) {
	verdicts := 0
	answer := func(body map[string]any) string {
		if data, _ := json.Marshal(body["tools"]); strings.Contains(string(data), `"name":"verdict"`) {
			verdicts++
			verdict := `{"risk":"low","authorization":"implied","quote":"","outcome":"approve","reason":"Routine step."}`
			call := map[string]any{"id": "v1", "type": "function", "function": map[string]any{"name": "verdict", "arguments": verdict}}
			reply, _ := json.Marshal(map[string]any{"id": "v", "model": "test-model", "choices": []any{map[string]any{
				"index": 0, "finish_reason": "tool_calls", "message": map[string]any{"role": "assistant", "tool_calls": []any{call}},
			}}})
			return string(reply)
		}
		return sseText("done")
	}
	chat := &fakeChat{replies: []func(map[string]any) string{
		func(map[string]any) string { return sseToolCall("c1", "shell", `{"command":"touch ../outside.txt"}`) }, answer, answer,
	}}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	home, work := setupRunHome(t, srv, "")
	name := config.PathIn(filepath.Join(home, config.DirName))
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, bytes.Replace(data, []byte("profile: reasonable"), []byte("profile: auto"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runWithStdin(t, "", "run", "--workdir", work, "touch ../outside.txt")
	if code != ExitOK || !strings.Contains(stderr, "never approved automatically") || !strings.Contains(stderr, "profile auto") {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(home, "outside.txt")); err == nil || verdicts != 0 {
		t.Errorf("ran without an operator: %d verdicts, %v\n%s", verdicts, err, stderr)
	}
}

func TestProviderFactoryKinds(t *testing.T) {
	factory := providerFactory(nil)
	p, err := factory(t.Context(), "a", config.Connection{Provider: "anthropic"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.(*provider.Anthropic); !ok {
		t.Fatalf("anthropic connection built %T", p)
	}
	t.Setenv("CODEX_HOME", filepath.Join(privateTempBase(t), ".codex"))
	p, err = factory(t.Context(), "c", config.Connection{Provider: "codex"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.(*provider.Codex); !ok || p.Name() != "codex" {
		t.Fatalf("codex connection built %T", p)
	}
	_, err = p.Chat(t.Context(), provider.Request{Model: "m"}, nil)
	want := "`codex login`"
	if runtime.GOOS == "windows" {
		want = "cannot be used on Windows"
	}
	if !errors.Is(err, provider.ErrCodexLogin) || !strings.Contains(err.Error(), want) {
		t.Fatalf("codex without a login: %v", err)
	}
	t.Setenv("CODEX_HOME", "relative/.codex")
	if _, err := factory(t.Context(), "c", config.Connection{Provider: "codex"}); err == nil || !strings.Contains(err.Error(), "CODEX_HOME") {
		t.Fatalf("relative CODEX_HOME: %v", err)
	}
	if _, err := factory(t.Context(), "x", config.Connection{Provider: "other"}); err == nil || !strings.Contains(err.Error(), `provider "other" is not supported`) {
		t.Fatalf("other: %v", err)
	}
}

func TestSessionCloseWaitsForTurn(t *testing.T) {
	dir := privateTempBase(t)
	store, err := state.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := &session{store: store}
	s.turns.Add(1)
	closed := make(chan struct{})
	go func() { s.close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("session closed while a turn was running")
	case <-time.After(100 * time.Millisecond):
	}
	if err := store.QueryRow(t.Context(), "SELECT 1").Scan(new(int)); err != nil {
		t.Fatalf("store closed under a running turn: %v", err)
	}
	s.turns.Done()
	<-closed
	if err := store.QueryRow(t.Context(), "SELECT 1").Scan(new(int)); err == nil {
		t.Fatal("store left open after the turn ended")
	}

	prev := closeWait
	closeWait = 50 * time.Millisecond
	t.Cleanup(func() { closeWait = prev })
	store2, err := state.Open(filepath.Join(dir, "state2.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store2.Close() })
	s = &session{store: store2}
	s.turns.Add(1)
	s.close()
	if err := store2.QueryRow(t.Context(), "SELECT 1").Scan(new(int)); err != nil {
		t.Fatalf("store closed under a stuck turn: %v", err)
	}
	s.turns.Done()
	deadline := time.Now().Add(time.Second)
	for store2.QueryRow(t.Context(), "SELECT 1").Scan(new(int)) == nil {
		if time.Now().After(deadline) {
			t.Fatal("store left open after the timed-out turn ended")
		}
		time.Sleep(time.Millisecond)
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
	chat.replies = []func(map[string]any) string{
		func(map[string]any) string { return sseToolCall("c1", "file_search", `{"pattern":"*.txt"}`) },
	}
	chat.bodies = nil
	code, _, errOut := runWithStdin(t, "", "run", "--workdir", work, "--max-steps", "1", "loop")
	if code != ExitError || !strings.Contains(errOut, "Reached the model-step limit after 1 requests; raise --max-steps") {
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
