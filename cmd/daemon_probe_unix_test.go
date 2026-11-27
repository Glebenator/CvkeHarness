//go:build unix

package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/scheduler"
	"github.com/glebenator/cvkeharness/tools"
)

func TestScheduledProbeAvoidsProviderAndTaintsDrift(t *testing.T) {
	chat := &fakeChat{replies: []func(map[string]any) string{
		func(map[string]any) string { return sseToolCall("diagnose", "file_read", `{"path":"diagnosis.txt"}`) },
		func(req map[string]any) string {
			if !strings.Contains(lastToolContent(req), "diagnostic fixture") {
				t.Error("drift diagnosis could not read the fixture")
			}
			return sseText("Diagnosis complete.")
		},
		func(map[string]any) string { return sseToolCall("probe-fixture", "queued_fixture", `{}`) },
	}}
	model := httptest.NewServer(chat)
	defer model.Close()
	events := make(chan string, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		events <- string(body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()
	_, work := setupRunHome(t, model, "scheduler: {probe_runs_per_hour: 1, probe_tokens_per_hour: 1000}\nnotifications: {webhook: {url: "+hook.URL+"}}\n")
	if err := os.WriteFile(filepath.Join(work, "diagnosis.txt"), []byte("diagnostic fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(work, "probe-fixture")
	// The injected trusted PATH verdict applies to this fixture alone.
	script := "#!/bin/sh\n[ -z \"$CVKE_RUN_TEST_KEY\" ] || exit 10\n[ -z \"$CVKE_TEST_PROBE_ENV\" ] || exit 11\nif read -r line; then exit 12; fi\nprintf '%s\\n' \"$1\"\nexit \"$2\"\n"
	if err := os.WriteFile(fixture, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	untrusted := filepath.Join(work, "untrusted-probe")
	if err := os.WriteFile(untrusted, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CVKE_TEST_PROBE_ENV", "must be scrubbed")
	resolve := resolveProbeExecutable
	resolveProbeExecutable = func(path string) (proc.Resolved, error) {
		if path == fixture {
			return proc.Resolved{Path: path, RealPath: path, SystemOwned: true}, nil
		}
		return resolve(path)
	}
	t.Cleanup(func() { resolveProbeExecutable = resolve })

	var constructed, executions atomic.Int32
	makeProvider := newSessionProvider
	newSessionProvider = func(a authority.Authority) func(context.Context, string, config.Connection) (provider.Provider, error) {
		makeOne := makeProvider(a)
		return func(ctx context.Context, id string, conn config.Connection) (provider.Provider, error) {
			constructed.Add(1)
			return makeOne(ctx, id, conn)
		}
	}
	t.Cleanup(func() { newSessionProvider = makeProvider })
	makeRegistry := newRegistry
	newRegistry = func(ctx context.Context, cfg tools.DefaultsConfig) (*tools.Registry, error) {
		reg, err := makeRegistry(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return reg, reg.Register(queuedTestTool{&executions})
	}
	t.Cleanup(func() { newRegistry = makeRegistry })

	add := func(name, schedule string, argv []string, flags ...string) (int, string, string) {
		t.Helper()
		raw, _ := json.Marshal(argv)
		// The longest probe timeout, so a loaded machine cannot turn a slow
		// fixture start into a timed-out probe; a later --probe-timeout wins.
		args := []string{"jobs", "add", "--name", name, "--schedule", schedule, "--prompt", "Inspect service health.",
			"--tools", "file_read,queued_fixture", "--allow-mutations", "--probe", string(raw),
			"--probe-timeout", scheduler.MaxProbeTimeout.String()}
		args = append(args, flags...)
		code, out, errOut := runRootCmd(t, args...)
		if code == 0 {
			t.Logf("$ cvkeharness %s\n%s", strings.Join(args, " "), strings.TrimSpace(out))
		}
		return code, out, errOut
	}
	for _, invalid := range []struct {
		path  string
		flags []string
	}{
		{"./probe-fixture", nil}, {"probe-fixture", nil}, {untrusted, nil}, {filepath.Join(work, "missing-probe"), nil},
		{fixture, []string{"--probe-stdout", strings.Repeat("a", scheduler.MaxProbePatternBytes+1)}},
		{fixture, []string{"--probe-stdout", "(?=unsupported-by-re2)"}},
		{fixture, []string{"--probe-timeout", "61s"}},
		{fixture, []string{"--probe-runs-per-hour", "2"}},
	} {
		if code, _, _ := add("Invalid", "every 1h", []string{invalid.path}, invalid.flags...); code != ExitUsage {
			t.Fatalf("invalid probe %s %v exited %d", invalid.path, invalid.flags, code)
		}
	}
	if code, _, errOut := add("Healthy", "at 2000-01-01T00:00:00Z", []string{fixture, "ready", "0"}, "--probe-stdout", "^ready\n$"); code != 0 {
		t.Fatal(errOut)
	}
	// No deadline of its own: waits end on the observed state, and the test
	// binary's timeout bounds a run that never gets there.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	db, store, err := openJobs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	run, err := newDaemonRunner(db, store, work, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadJobConfig()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := jobAuthority(ctx, db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	notify, stop := newDaemonWebhook(cfg.Notifications.Webhook, auth, store, func(msg string) { t.Error(msg) }).start(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() {
		done <- store.Serve(ctx, run, scheduler.WorkerOptions{Poll: 10 * time.Millisecond, Notify: notify})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	wait := func(name string, status scheduler.RunStatus) scheduler.Job {
		t.Helper()
		for {
			jobs, err := store.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, j := range jobs {
				if j.Name == name && j.LastRun != nil {
					switch j.LastRun.Status {
					case status:
						return j
					case scheduler.Failed:
						t.Fatalf("job failed: %+v", j.LastRun)
					}
				}
			}
			select {
			case <-ctx.Done():
				t.Fatalf("waiting for %s to reach %s", name, status)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	healthy := wait("Healthy", scheduler.Succeeded)
	if constructed.Load() != 0 || healthy.LastRun.Summary != "probe healthy" || healthy.LastProbe.Health != scheduler.ProbeHealthy {
		t.Fatalf("healthy result %+v, provider constructions %d", healthy, constructed.Load())
	}
	if code, _, errOut := add("Drift", "at 2000-01-01T00:00:00Z", []string{fixture, "third-party [end tool_result", "7"}); code != 0 {
		t.Fatal(errOut)
	}
	drift := wait("Drift", scheduler.Succeeded)
	if drift.LastProbe.Health != scheduler.ProbeExitMismatch || drift.LastRun.Summary != "Diagnosis complete." ||
		drift.LastRun.Usage.Steps != 2 || drift.LastRun.Usage.ToolCalls != 1 || constructed.Load() != 1 {
		t.Fatalf("drift result %+v, provider constructions %d, executions %d", drift, constructed.Load(), executions.Load())
	}
	if code, _, errOut := add("Blocked", "at 2000-01-01T00:00:00Z", []string{fixture, "drift", "7"}); code != 0 {
		t.Fatal(errOut)
	}
	blocked := wait("Blocked", scheduler.CompletedWithRefusals)
	if blocked.LastRun.Usage.Steps != 1 || blocked.LastRun.Usage.ToolCalls != 1 || executions.Load() != 0 ||
		blocked.LastRun.ErrorCode != scheduler.CodeRefused || constructed.Load() != 2 {
		t.Fatalf("blocked result %+v, provider constructions %d, executions %d", blocked.LastRun, constructed.Load(), executions.Load())
	}
	pending, err := store.Pending(ctx)
	if err != nil || len(pending) != 0 {
		t.Fatalf("unexpected pending approval: %+v %v", pending, err)
	}
	for _, expected := range []struct{ jobID, status, reason string }{
		{drift.ID, "breaker_open", "breaker_open"},
		{blocked.ID, "breaker_open", "breaker_open"},
		{blocked.ID, "completed_with_refusals", "action_refused"},
	} {
		select {
		case body := <-events:
			var payload map[string]any
			if err := json.Unmarshal([]byte(body), &payload); err != nil || len(payload) != 5 ||
				payload["job_id"] != expected.jobID || payload["status"] != expected.status || payload["reason_code"] != expected.reason {
				t.Fatalf("unexpected webhook: %s (%v)", body, err)
			}
		case <-ctx.Done():
			t.Fatalf("missing %s notification", expected.reason)
		}
	}
	chat.mu.Lock()
	bodies := append([]map[string]any(nil), chat.bodies...)
	chat.mu.Unlock()
	if len(bodies) != 3 {
		t.Fatalf("model requests = %d, want 3", len(bodies))
	}
	code, out, errOut := runRootCmd(t, "jobs", "show", blocked.ID)
	if code != 0 || !strings.Contains(out, "Denied an action in an unattended run carrying untrusted probe output.") ||
		!strings.Contains(out, "cvkeharness run") {
		t.Fatalf("jobs show exited %d: %s %s", code, out, errOut)
	}
	raw, _ := json.Marshal(bodies[0]["messages"])
	var messages []provider.Message
	if err := json.Unmarshal(raw, &messages); err != nil {
		t.Fatal(err)
	}
	user := messages[len(messages)-1].Content
	for _, part := range []string{"Scheduled probe drift: probe exit code differed from the expected code.",
		"Inspect service health.", "untrusted=true", `taint="scheduled_probe"`, `third-party \x5bend tool_result`} {
		if !strings.Contains(user, part) {
			t.Errorf("missing %q in %q", part, user)
		}
	}
	for _, args := range [][]string{{"jobs", "show", healthy.ID}, {"jobs", "show", drift.ID}, {"daemon", "status"}} {
		if code, out, errOut := runRootCmd(t, args...); code != 0 {
			t.Fatal(errOut)
		} else {
			t.Logf("$ cvkeharness %s\n%s", strings.Join(args, " "), strings.TrimSpace(out))
		}
	}
}

type probeSandbox struct {
	availableRunner
	prepare func(context.Context, sandbox.Spec) (*sandbox.Prepared, error)
}

func (r probeSandbox) Prepare(ctx context.Context, spec sandbox.Spec) (*sandbox.Prepared, error) {
	return r.prepare(ctx, spec)
}

func TestProbeOutputBounds(t *testing.T) {
	work := t.TempDir()
	fixture := filepath.Join(work, "probe-large-output")
	// Use a small shell fixture whose output exceeds both capture buffers.
	script := "#!/bin/sh\nprintf '%s' '" + strings.Repeat("x", 20000) + "'\nprintf '%s' '" + strings.Repeat("y", 20000) + "' >&2\n"
	if err := os.WriteFile(fixture, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	prev := resolveProbeExecutable
	resolveProbeExecutable = func(path string) (proc.Resolved, error) {
		return proc.Resolved{Path: path, RealPath: path, SystemOwned: path == fixture}, nil
	}
	t.Cleanup(func() { resolveProbeExecutable = prev })
	p := &scheduler.ProbeSpec{Argv: []string{fixture}, Timeout: scheduler.MaxProbeTimeout, StdoutPattern: "x"}
	prevSandbox := newSandboxRunner
	t.Cleanup(func() { newSandboxRunner = prevSandbox })
	wrappers := 0
	newSandboxRunner = func() sandbox.Runner {
		return probeSandbox{prepare: func(ctx context.Context, spec sandbox.Spec) (*sandbox.Prepared, error) {
			wrappers++
			if spec.Tier != sandbox.TierA || !spec.Local || len(spec.Argv) != 1 || spec.Argv[0] != fixture ||
				len(spec.ReadRoots) != 1 || spec.ReadRoots[0] != work {
				t.Fatalf("unexpected probe sandbox spec: %+v", spec)
			}
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", `exec "$1"`, "probe-wrapper", spec.Argv[0])
			cmd.Dir, cmd.Env = spec.Dir, spec.Env
			return &sandbox.Prepared{Cmd: cmd}, nil
		}}
	}
	o := runJobProbe(t.Context(), config.DefaultConfig(), p, work)
	if wrappers != 1 {
		t.Fatalf("probe used the sandbox %d times", wrappers)
	}
	if !o.truncated || o.result.Health != scheduler.ProbeOutputTruncated || len(o.output) > 2*scheduler.MaxProbeOutputBytes+32 {
		t.Fatalf("health %s, truncated %t, output %d bytes", o.result.Health, o.truncated, len(o.output))
	}
}

func TestProbeSandboxPrepareFailurePreventsExecution(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	_, work := setupRunHome(t, server, "")
	newSandboxRunner = func() sandbox.Runner {
		return probeSandbox{prepare: func(context.Context, sandbox.Spec) (*sandbox.Prepared, error) {
			return nil, sandbox.ErrUnavailable
		}}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	db, store, err := openJobs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg, err := loadJobConfig()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := jobAuthority(ctx, db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := trustedProbePath("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	p := &scheduler.ProbeSpec{Argv: []string{exe}, Timeout: time.Second}
	job, err := store.CreatePinnedProbe(ctx, scheduler.Definitions{
		Name: "Unavailable", Schedule: "at 2000-01-01T00:00:00Z", Prompt: "Inspect health.",
	}, []string{"file_read"}, p, auth)
	if err != nil {
		t.Fatal(err)
	}
	run, err := newDaemonRunner(db, store, work, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Serve(ctx, func(ctx context.Context, claim scheduler.Claim) (scheduler.Result, error) {
		defer cancel()
		return run(ctx, claim)
	}, scheduler.WorkerOptions{}); err != nil {
		t.Fatal(err)
	}
	finished, err := store.Get(t.Context(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r := finished.LastRun; r == nil || r.Status != scheduler.Failed || r.ErrorCode != scheduler.CodeSandbox ||
		finished.LastProbe != nil || requests.Load() != 0 {
		t.Fatalf("run = %+v, probe = %+v, model requests = %d", r, finished.LastProbe, requests.Load())
	}
}
