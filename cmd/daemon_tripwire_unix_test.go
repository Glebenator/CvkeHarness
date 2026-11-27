//go:build unix

// Tests the daemon policy tripwire, webhook delivery, and terminal acknowledgment.

package cmd

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/scheduler"
)

func TestDaemonPolicyTripwireAndTerminalAcknowledgment(t *testing.T) {
	const key = "scheduler-signature-fixture"
	t.Setenv("CVKE_WEBHOOK_TEST_KEY", key)
	type delivery struct{ body, signature string }
	webhooks := make(chan delivery, 8)
	var fail atomic.Bool
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected webhook request: %v, %v", r.Method, err)
		}
		webhooks <- delivery{string(body), r.Header.Get("X-Cvkeharness-Signature")}
		if fail.Load() {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer hook.Close()
	chat := &fakeChat{replies: []func(map[string]any) string{func(map[string]any) string { return sseText("Done.") }}}
	model := httptest.NewServer(chat)
	defer model.Close()
	home, work := setupRunHome(t, model, fmt.Sprintf("notifications:\n  webhook:\n    url: %s\n    secret_ref: env://CVKE_WEBHOOK_TEST_KEY\n", hook.URL))

	if code, _, errOut := runRootCmd(t, "jobs", "add", "--name", "Scheduled", "--schedule", "every 1h", "--prompt", " Check health. "); code != 0 {
		t.Fatal(errOut)
	}
	db, store, err := openJobs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	jobs, err := store.List(t.Context())
	if err != nil || len(jobs) != 1 || jobs[0].Prompt != " Check health. " {
		t.Fatalf("jobs: %+v, %v", jobs, err)
	}
	job := jobs[0]
	cfg, err := loadJobConfig()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := jobAuthority(t.Context(), db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitializePolicy(t.Context(), auth); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, config.DirName, config.FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), "profile: reasonable", "profile: extra_strict", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		fail.Store(i == 1)
		if code, _, errOut := runRootCmd(t, "daemon", "run", "--workdir", work); code != ExitPolicyTripwire || !strings.Contains(errOut, "cvkeharness policy ack") {
			t.Fatalf("daemon exited %d: %s", code, errOut)
		}
		select {
		case sent := <-webhooks:
			assertWebhook(t, sent.body, sent.signature, key, "", "failed", "policy_changed")
		default:
			t.Fatal("missing tripwire webhook")
		}
	}
	if code, out, errOut := runRootCmd(t, "daemon", "status"); code != 0 || !strings.Contains(out, "Webhook delivery failures: 1") {
		t.Fatalf("daemon status exited %d: %s %s", code, out, errOut)
	}
	if code, _, _ := runRootCmd(t, "policy", "ack"); code != ExitUsage {
		t.Fatalf("nonterminal acknowledgment exited %d", code)
	}
	term := startREPL(t, "policy", "ack")
	term.waitFor("Press [a] to approve once", 1)
	term.send("a")
	if code := term.exitCode(); code != 0 || !strings.Contains(term.output(), job.ID) {
		t.Fatalf("policy ack exited %d: %s", code, term.output())
	}
	if code, out, errOut := runRootCmd(t, "jobs", "show", job.ID); code != 0 || !strings.Contains(out, string(scheduler.PinsPolicyChanged)) {
		t.Fatalf("jobs show exited %d: %s %s", code, out, errOut)
	}
	if code, _, _ := runRootCmd(t, "jobs", "repin", job.ID); code != ExitUsage {
		t.Fatalf("nonterminal repin exited %d", code)
	}
	term = startREPL(t, "jobs", "repin", job.ID, "--tools", "file_read")
	term.waitFor("Press [a] to approve once", 1)
	term.send("a")
	if code := term.exitCode(); code != 0 || !strings.Contains(term.output(), "Repinned job") {
		t.Fatalf("jobs repin exited %d: %s", code, term.output())
	}
	fail.Store(false)
	if _, err := store.RunNow(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	term = startREPL(t, "daemon", "run", "--workdir", work)
	deadline := time.NewTimer(2 * time.Minute)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		runs, err := store.Runs(t.Context(), job.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(runs) == 1 && runs[0].Status == scheduler.Succeeded {
			break
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("daemon did not run after ack and repin: %+v, %s", runs, term.output())
		}
	}
	term.send("\x03")
	if code := term.exitCode(); code != 0 {
		t.Fatalf("daemon exited %d: %s", code, term.output())
	}
}

func assertWebhook(t *testing.T, body, signature, key, id, status, reason string) {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil || len(fields) != 5 {
		t.Fatalf("webhook body %q: %v", body, err)
	}
	var at time.Time
	if err := json.Unmarshal(fields["timestamp"], &at); err != nil || at.IsZero() {
		t.Fatalf("invalid timestamp: %s", fields["timestamp"])
	}
	expected := fmt.Sprintf(`{"schema":"cvkeharness.notification/1","job_id":%q,"status":%q,"reason_code":%q,"timestamp":%s}`, id, status, reason, fields["timestamp"])
	if body != expected {
		t.Fatalf("got %s, want %s", body, expected)
	}
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(expected))
	if signature != fmt.Sprintf("sha256=%x", mac.Sum(nil)) {
		t.Fatalf("invalid webhook signature %s", signature)
	}
}
