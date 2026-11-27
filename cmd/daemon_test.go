package cmd

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/scheduler"
	"github.com/glebenator/cvkeharness/tools"
)

func TestJobsCLIAndDaemonStatus(t *testing.T) {
	setupCmdHome(t)
	if code, _, errOut := runRootCmd(t, "config", "init"); code != 0 {
		t.Fatal(errOut)
	}
	commands := [][]string{
		{"jobs", "add", "--name", "Check disk", "--schedule", "every 5m", "--prompt", "Report disk use."},
		{"jobs", "list"},
		{"daemon", "status"},
		{"jobs", "approvals"},
	}
	for _, args := range commands {
		code, out, errOut := runRootCmd(t, args...)
		if code != 0 {
			t.Fatalf("%v exited %d: %s", args, code, errOut)
		}
		t.Logf("$ cvkeharness %s\n%s", strings.Join(args, " "), strings.TrimSuffix(out, "\n"))
	}
	code, out, errOut := runRootCmd(t, "jobs", "list", "--json")
	if code != 0 {
		t.Fatal(errOut)
	}
	var jobs []scheduler.Job
	if err := json.Unmarshal([]byte(out), &jobs); err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].Name != "Check disk" || jobs[0].State != "scheduled" {
		t.Fatalf("jobs = %+v", jobs)
	}
	want := []string{"file_read", "file_search", "log_inspect", "service_inspect"}
	if names, err := jobs[0].PinnedTools(); err != nil || !slices.Equal(names, want) {
		t.Fatalf("default tools = %v, want %v (%v)", names, want, err)
	}
	id := jobs[0].ID
	for _, args := range [][]string{{"jobs", "show", id}, {"policy", "show"}} {
		if code, out, errOut := runRootCmd(t, args...); code != 0 {
			t.Fatal(errOut)
		} else if args[0] == "policy" && !strings.HasPrefix(out, "Profile: reasonable\n") {
			t.Fatalf("policy show first line: %q", out)
		} else {
			t.Logf("$ cvkeharness %s\n%s", strings.Join(args, " "), strings.TrimSuffix(out, "\n"))
		}
	}
	for _, command := range []string{"pause", "resume", "run-now"} {
		if code, _, errOut := runRootCmd(t, "jobs", command, id); code != 0 {
			t.Fatal(errOut)
		}
	}
	if code, _, errOut := runRootCmd(t, "jobs", "run-now", id); code == 0 || !strings.Contains(errOut, "active run") {
		t.Fatalf("second run-now: exit %d, %s", code, errOut)
	}
}

func TestJobsAddMutationPinsRequireOptIn(t *testing.T) {
	setupCmdHome(t)
	if code, _, errOut := runRootCmd(t, "config", "init"); code != 0 {
		t.Fatal(errOut)
	}
	args := []string{"jobs", "add", "--name", "Cron", "--schedule", "every 5m", "--prompt", "Review cron.",
		"--tools", tools.SystemCronManageName}
	if code, _, errOut := runRootCmd(t, args...); code != ExitUsage || !strings.Contains(errOut, "requires --allow-mutations") {
		t.Fatalf("pinning cron without opt-in exited %d: %s", code, errOut)
	}
	if code, _, errOut := runRootCmd(t, append(args, "--allow-mutations")...); code != 0 {
		t.Fatal(errOut)
	}
	db, store, err := openJobs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	jobs, err := store.List(t.Context())
	if err != nil || len(jobs) != 1 {
		t.Fatalf("jobs = %+v (%v)", jobs, err)
	}
	if names, err := jobs[0].PinnedTools(); err != nil || !slices.Equal(names, []string{tools.SystemCronManageName}) {
		t.Fatalf("explicit tools = %v (%v)", names, err)
	}
}

func TestScheduledSessionOffersConfiguredMemoryTools(t *testing.T) {
	chat := &fakeChat{replies: []func(map[string]any) string{
		func(map[string]any) string { return sseText("Finished.") },
	}}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	_, work := setupRunHome(t, srv, "target: {id: lab, environment: staging}\nscheduler: {tokens_per_run: 480}\n")
	ctx := t.Context()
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
	job, err := store.CreatePinnedProbe(ctx, scheduler.Definitions{Name: "Memory", Schedule: "every 1h", Prompt: "Check the available tools."},
		[]string{tools.MemoryRecallName}, nil, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RunNow(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var result scheduler.Result
	var runErr error
	err = store.Serve(ctx, func(ctx context.Context, claim scheduler.Claim) (scheduler.Result, error) {
		defer cancel()
		result, runErr = run(ctx, claim)
		return result, runErr
	}, scheduler.WorkerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	err = runErr
	if err != nil || result.Summary != "Finished." {
		t.Fatalf("scheduled result = %+v, %v", result, err)
	}
	chat.mu.Lock()
	defer chat.mu.Unlock()
	if len(chat.bodies) != 1 {
		t.Fatalf("model requests = %d, want 1", len(chat.bodies))
	}
	if cap, ok := chat.bodies[0]["max_tokens"].(float64); !ok || cap <= 0 || cap > 480 {
		t.Fatalf("provider request token cap = %v", chat.bodies[0]["max_tokens"])
	}
	specs, ok := chat.bodies[0]["tools"].([]any)
	if !ok || len(specs) != 1 {
		t.Fatal("scheduled model request did not include exactly one pinned tool")
	}
	for _, spec := range specs {
		entry, _ := spec.(map[string]any)
		fn, _ := entry["function"].(map[string]any)
		if fn["name"] == tools.MemoryRecallName {
			return
		}
	}
	t.Fatalf("scheduled model request did not offer %q", tools.MemoryRecallName)
}

func TestDaemonUnitDirectives(t *testing.T) {
	unit := systemdUnit("/usr/local/bin/cvkeharness", 1000)
	expected := map[string]string{
		"WorkingDirectory": "%h", "ExecStart": `"/usr/local/bin/cvkeharness" daemon run`,
		"UMask": "0077", "StateDirectoryMode": "0700", "LimitCORE": "0", "KillMode": "control-group",
		"LockPersonality": "yes", "RestrictSUIDSGID": "yes", "Restart": "on-failure", "RestartPreventExitStatus": "78",
	}
	section := ""
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(line, "[") {
			section = line
		}
		if section != "[Service]" || strings.HasPrefix(line, "#") || line == "" || line == "[Service]" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || expected[key] != value {
			t.Fatalf("unexpected service directive %q", line)
		}
		delete(expected, key)
	}
	if len(expected) != 0 {
		t.Fatalf("missing service directives: %v", expected)
	}
	for _, name := range []string{"NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp"} {
		if strings.Contains(unit, name+"=") {
			t.Errorf("unit contains %s", name)
		}
	}
	if !strings.Contains(unit, "# LoadCredential=provider-key:%h/.cvkeharness/secrets/provider-key\n") ||
		!strings.Contains(unit, "#   api_key: file:///run/user/1000/credentials/cvkeharness-scheduler.service/provider-key\n") ||
		!strings.Contains(unit, "directory (%d, exported to") || strings.Contains(unit, "%!") || strings.Contains(unit, "<uid>") {
		t.Fatalf("credential example:\n%s", unit)
	}
	plist := launchdUnit("/example/<app>", "/example/a & b")
	var parsed struct{ XMLName xml.Name }
	if err := xml.Unmarshal([]byte(plist), &parsed); err != nil || parsed.XMLName.Local != "plist" {
		t.Fatalf("invalid plist: %v", err)
	}
}

// TestDaemonStatusReportsIdleDaemon: a running daemon with nothing to lease
// is reported as running by its heartbeat, and as stopped once it exits.
func TestDaemonStatusReportsIdleDaemon(t *testing.T) {
	setupCmdHome(t)
	if code, _, errOut := runRootCmd(t, "config", "init"); code != 0 {
		t.Fatal(errOut)
	}
	if code, out, errOut := runRootCmd(t, "daemon", "status"); code != 0 || !strings.Contains(out, "Daemon: not running") {
		t.Fatalf("daemon status before start exited %d: %s %s", code, out, errOut)
	}
	db, store, err := openJobs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- store.Serve(ctx, func(context.Context, scheduler.Claim) (scheduler.Result, error) {
			return scheduler.Result{}, nil
		}, scheduler.WorkerOptions{Lease: time.Hour})
	}()
	for {
		status, err := store.Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if status.DaemonRunning() {
			break
		}
		time.Sleep(time.Millisecond)
	}
	code, out, errOut := runRootCmd(t, "daemon", "status")
	if code != 0 || !strings.Contains(out, "Daemon: running on ") || !strings.Contains(out, "Active leases: 0") {
		t.Fatalf("idle daemon status exited %d: %s %s", code, out, errOut)
	}
	code, out, errOut = runRootCmd(t, "daemon", "status", "--json")
	var snap scheduler.Snapshot
	if code != 0 || json.Unmarshal([]byte(out), &snap) != nil || len(snap.Daemons) != 1 {
		t.Fatalf("daemon status --json exited %d: %s %s", code, out, errOut)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runRootCmd(t, "daemon", "status"); code != 0 || !strings.Contains(out, "Daemon: not running") {
		t.Fatalf("stopped daemon still reported: %s", out)
	}
}

// TestJobsShowFlagsMutatingPins: a pinned tool outside the local read-only
// set (for example one pinned before it left that set) is called out.
func TestJobsShowFlagsMutatingPins(t *testing.T) {
	setupCmdHome(t)
	if code, _, errOut := runRootCmd(t, "config", "init"); code != 0 {
		t.Fatal(errOut)
	}
	add := func(name string, extra ...string) {
		t.Helper()
		args := append([]string{"jobs", "add", "--name", name, "--schedule", "every 1h", "--prompt", "Check."}, extra...)
		if code, out, errOut := runRootCmd(t, args...); code != 0 {
			t.Fatalf("jobs add exited %d: %s %s", code, out, errOut)
		}
	}
	add("a-read-only")
	add("b-mutating", "--tools", "file_read,shell", "--allow-mutations")
	code, out, errOut := runRootCmd(t, "jobs", "list", "--json")
	var jobs []scheduler.Job
	if code != 0 || json.Unmarshal([]byte(out), &jobs) != nil || len(jobs) != 2 {
		t.Fatalf("jobs list exited %d: %s %s", code, out, errOut)
	}
	readOnly, mutating := jobs[0].ID, jobs[1].ID
	if code, out, errOut := runRootCmd(t, "jobs", "show", readOnly); code != 0 || strings.Contains(out, "Not read-only") {
		t.Fatalf("read-only job flagged (%d): %s %s", code, out, errOut)
	}
	code, out, errOut = runRootCmd(t, "jobs", "show", mutating)
	if code != 0 || !strings.Contains(out, "Not read-only: shell (") || strings.Contains(out, "Not read-only: file_read") {
		t.Fatalf("mutating pin not flagged (%d): %s %s", code, out, errOut)
	}
}

// sseWithUsage appends an OpenAI usage chunk to a scripted stream body.
func sseWithUsage(body string, prompt, completion int) string {
	usage, _ := json.Marshal(map[string]any{"id": "c", "object": "chat.completion.chunk", "model": "test-model",
		"choices": []any{}, "usage": map[string]any{"prompt_tokens": prompt, "completion_tokens": completion}})
	return strings.TrimSuffix(body, "data: [DONE]\n\n") + "data: " + string(usage) + "\n\ndata: [DONE]\n\n"
}

func TestScheduledJobWithSmallToolCallsFitsDefaultBudget(t *testing.T) {
	var replies []func(map[string]any) string
	for i := range 4 {
		name := fmt.Sprintf("f%d.txt", i)
		replies = append(replies, func(map[string]any) string {
			// Input is re-sent each request: roughly 3k tokens of context.
			return sseWithUsage(sseToolCall(fmt.Sprintf("read-%d", i), "file_read", `{"path":"`+name+`"}`), 3000+200*i, 40)
		})
	}
	replies = append(replies, func(map[string]any) string { return sseWithUsage(sseText("All four read."), 3900, 20) })
	chat := &fakeChat{replies: replies}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	_, work := setupRunHome(t, srv, "target: {id: lab, environment: staging}\n")
	for i := range 4 {
		if err := os.WriteFile(filepath.Join(work, fmt.Sprintf("f%d.txt", i)), []byte("small\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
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
	job, err := store.CreatePinnedProbe(ctx, scheduler.Definitions{Name: "Reads", Schedule: "every 1h", Prompt: "Read f0..f3."},
		[]string{"file_read"}, nil, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RunNow(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var result scheduler.Result
	var runErr error
	if err := store.Serve(ctx, func(ctx context.Context, claim scheduler.Claim) (scheduler.Result, error) {
		defer cancel()
		result, runErr = run(ctx, claim)
		return result, runErr
	}, scheduler.WorkerOptions{}); err != nil {
		t.Fatal(err)
	}
	if runErr != nil || result.Summary != "All four read." || result.Usage.ToolCalls != 4 {
		t.Fatalf("scheduled result = %+v, %v", result, runErr)
	}
	chat.mu.Lock()
	defer chat.mu.Unlock()
	if len(chat.bodies) != 5 {
		t.Fatalf("model requests = %d, want 5", len(chat.bodies))
	}
	for i, body := range chat.bodies {
		if cap, _ := body["max_tokens"].(float64); int(cap) != agent.DefaultBudgetedMaxTokens {
			t.Fatalf("request %d max_tokens = %v, want %d", i, body["max_tokens"], agent.DefaultBudgetedMaxTokens)
		}
	}
}

func TestScheduledTokenBudgetErrorNamesItsSetting(t *testing.T) {
	limits := scheduler.BreakerLimits{TokensPerHour: 300_000}
	if got := scheduler.TokenBudgetError(scheduler.DefaultTokensPerRun, limits).Error(); got !=
		"Run stopped at its 100000-token budget (scheduler.tokens_per_run). Raise it in config.yaml." {
		t.Fatalf("per-run message = %q", got)
	}
	if got := scheduler.TokenBudgetError(4000, limits).Error(); !strings.Contains(got, "(scheduler.tokens_per_hour)") {
		t.Fatalf("hourly message = %q", got)
	}
}

// n1, n5: run-now refuses a job that needs repin instead of queueing a run
// that would block jobs repin; pause, resume and remove say what they did.
func TestJobsRunNowRefusesStalePinsAndTogglesReport(t *testing.T) {
	home, _ := setupCmdHome(t)
	if code, _, errOut := runRootCmd(t, "config", "init"); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := runRootCmd(t, "jobs", "add", "--name", "nightly", "--schedule", "every 1h", "--prompt", "Report disk use."); code != 0 {
		t.Fatal(errOut)
	}
	code, out, errOut := runRootCmd(t, "jobs", "list", "--json")
	var jobs []scheduler.Job
	if code != 0 || json.Unmarshal([]byte(out), &jobs) != nil || len(jobs) != 1 {
		t.Fatalf("jobs list: %s %s", out, errOut)
	}
	id := jobs[0].ID
	for _, tc := range []struct{ command, want string }{
		{"pause", `Paused nightly. Resume with "cvkeharness jobs resume ` + id + `".`},
		{"resume", `Resumed nightly. Pause it with "cvkeharness jobs pause ` + id + `".`},
	} {
		if code, out, errOut := runRootCmd(t, "jobs", tc.command, id); code != 0 || strings.TrimSpace(out) != tc.want {
			t.Fatalf("jobs %s exited %d: %q %s", tc.command, code, out, errOut)
		}
	}
	path := filepath.Join(home, config.DirName, config.FileName)
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), "profile: reasonable") {
		t.Fatalf("config: %v\n%s", err, raw)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), "profile: reasonable", "profile: extra_strict", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runRootCmd(t, "jobs", "run-now", id)
	if want := "Refused: nightly needs repin (policy changed). Run cvkeharness jobs repin " + id + " first."; code == 0 || !strings.Contains(errOut, want) {
		t.Fatalf("run-now on stale pins exited %d: %s", code, errOut)
	}
	if code, out, errOut := runRootCmd(t, "jobs", "runs", id); code != 0 || strings.Contains(out, "queued") {
		t.Fatalf("run-now queued a run: %s %s", out, errOut)
	}
	if code, out, errOut := runRootCmd(t, "jobs", "remove", id); code != 0 || strings.TrimSpace(out) != "Removed nightly and its run history." {
		t.Fatalf("jobs remove exited %d: %q %s", code, out, errOut)
	}
}

// n6: launchd does not inherit the shell environment; daemon unit says so
// for every env:// key, on stderr so the plist on stdout stays clean.
func TestDaemonUnitWarnsLaunchdDropsEnvKeys(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("launchd unit is macOS-only")
	}
	srv := httptest.NewServer(&fakeChat{})
	defer srv.Close()
	setupRunHome(t, srv, "")
	code, out, errOut := runRootCmd(t, "daemon", "unit")
	if code != 0 || !strings.HasPrefix(out, "<?xml") || strings.Contains(out, "Warning") {
		t.Fatalf("daemon unit exited %d: %s %s", code, out, errOut)
	}
	if !strings.Contains(errOut, "launchd does not pass your shell environment") || !strings.Contains(errOut, "CVKE_RUN_TEST_KEY") {
		t.Fatalf("missing launchd env:// warning: %q", errOut)
	}
}
