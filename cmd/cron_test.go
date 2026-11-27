package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/systemcron"
	"github.com/spf13/cobra"
)

type cronCLIEnv struct {
	dir       string
	storePath string
	auditPath string
	client    *systemcron.Client
	auth      authority.Authority
	closeDB   func()
}

func newCronCLIEnv(t *testing.T, initial string, exists bool, profile sp.Profile) *cronCLIEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake crontab script test")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	stateDir := filepath.Join(dir, "state")
	for _, d := range []string{binDir, stateDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	storePath := filepath.Join(dir, "crontab.txt")
	if exists {
		if err := os.WriteFile(storePath, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf(`#!/bin/sh
set -eu
STORE=%q
case "${1:-}" in
  -l)
    if [ ! -f "$STORE" ]; then
      echo "crontab: no crontab for testuser" >&2
      exit 1
    fi
    cat "$STORE"
    ;;
  -)
    cat > "$STORE"
    ;;
  *)
    exit 2
    ;;
esac
`, storePath)
	if err := os.WriteFile(filepath.Join(binDir, "crontab"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	client, err := systemcron.New(systemcron.Config{TrustedPath: []string{binDir}})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := sp.Resolve(&sp.Selection{Version: sp.SchemaVersion, Profile: profile})
	if err != nil {
		t.Fatal(err)
	}
	db, err := state.Open(filepath.Join(stateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	auth, err := authority.New(context.Background(), db, authority.Options{Policy: policy})
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &cronCLIEnv{
		dir: dir, storePath: storePath, auditPath: filepath.Join(stateDir, "audit.jsonl"),
		client: client, auth: auth, closeDB: func() {},
	}
}

func (e *cronCLIEnv) run(t *testing.T, broker approval.Broker, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := newCronCommand(func(*cobra.Command) (*cronRuntime, error) {
		return &cronRuntime{
			client: e.client, auth: e.auth, broker: broker,
			host: "cli-box", home: e.dir, workDir: e.dir, isRoot: false, closeFn: func() {},
		}, nil
	})
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err = cmd.ExecuteContext(context.Background())
	return outBuf.String(), errBuf.String(), err
}

func (e *cronCLIEnv) store(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(e.storePath)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (e *cronCLIEnv) auditLog(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(e.auditPath)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type staticCronBroker struct {
	outcome approval.Outcome
	cards   []approval.EffectCard
}

func (b *staticCronBroker) Decide(_ context.Context, req approval.Request) (approval.Decision, error) {
	b.cards = append(b.cards, req.Card)
	return approval.Decision{Outcome: b.outcome, Tier: approval.EffectiveTier(req.Card), Channel: "test"}, nil
}

func TestCronCLIPipedStdinNeverApproves(t *testing.T) {
	env := newCronCLIEnv(t, "", false, sp.ProfileReasonable)
	// Pass broker=nil so the CLI builds approval.NewCLIBroker on piped stdin ("a\n").
	_, _, err := env.run(t, nil, "a\nnightly-backup\n", "add", "--name", "nightly-backup", "--schedule", "0 3 * * *", "--command", "echo ok")
	if err == nil {
		t.Fatal("expected piped stdin to reject crontab add")
	}
	if got := env.store(t); got != "" {
		t.Fatalf("piped stdin installed crontab: %q", got)
	}
	if audit := env.auditLog(t); !strings.Contains(audit, `"approval.decided"`) || !strings.Contains(audit, `"rejected"`) {
		t.Fatalf("expected rejected approval audit event, got:\n%s", audit)
	}
}

func TestCronCLIAddListShowUpdateRemoveAndMasking(t *testing.T) {
	secret := "CliSecretPass4242"
	env := newCronCLIEnv(t, "0 1 * * * echo https://ops:OtherSecret99@unmanaged.example\n", true, sp.ProfileReasonable)
	broker := &staticCronBroker{outcome: approval.Approved}

	// Add with secret in URL userinfo.
	out, _, err := env.run(t, broker, "", "add", "--name", "sync-hook", "--schedule", "*/5 * * * *", "--command", "curl -fsS https://bot:"+secret+"@hooks.example/run")
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	if !strings.Contains(out, "add sync-hook") {
		t.Fatalf("unexpected add stdout: %q", out)
	}
	if len(broker.cards) != 1 || strings.Contains(broker.cards[0].Command, secret) {
		t.Fatalf("card leaked secret or missing: %+v", broker.cards)
	}
	if audit := env.auditLog(t); strings.Contains(audit, secret) || !strings.Contains(audit, `"kind":"systemcron.outcome"`) || !strings.Contains(audit, `"applied"`) {
		t.Fatalf("audit leaked secret or missing applied event:\n%s", audit)
	}

	// List --json hides unmanaged by default and masks secret.
	listOut, _, err := env.run(t, broker, "", "list", "--json")
	if err != nil {
		t.Fatalf("list --json failed: %v", err)
	}
	if strings.Contains(listOut, secret) || strings.Contains(listOut, "OtherSecret99") || strings.Contains(listOut, "unmanaged.example") {
		t.Fatalf("list --json leaked secret or unmanaged content:\n%s", listOut)
	}
	var listData struct {
		Entries []struct {
			ID string `json:"id"`
		} `json:"entries"`
		UnmanagedCount int    `json:"unmanaged_line_count"`
		Digest         string `json:"crontab_digest"`
	}
	if err := json.Unmarshal([]byte(listOut), &listData); err != nil {
		t.Fatal(err)
	}
	if len(listData.Entries) != 1 || listData.UnmanagedCount != 1 {
		t.Fatalf("unexpected list json: %+v", listData)
	}
	id := listData.Entries[0].ID

	// Show --json by ID masks secret.
	showOut, _, err := env.run(t, broker, "", "show", "--id", id, "--json")
	if err != nil {
		t.Fatalf("show --json failed: %v", err)
	}
	if strings.Contains(showOut, secret) || !strings.Contains(showOut, "REDACTED") {
		t.Fatalf("show --json did not mask secret:\n%s", showOut)
	}

	// Update by ID succeeds.
	if _, _, err := env.run(t, broker, "", "update", "--id", id, "--schedule", "0 4 * * *", "--command", "echo updated"); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !strings.Contains(env.store(t), "0 4 * * * echo updated") {
		t.Fatalf("update did not persist:\n%s", env.store(t))
	}

	// Denied command under policy refuses and audits tool.denied.
	if _, _, err := env.run(t, broker, "", "add", "--name", "bad-wipe", "--schedule", "0 4 * * *", "--command", "dd if=/dev/zero of=/dev/sda"); err == nil {
		t.Fatal("expected policy-denied command to fail")
	}
	if audit := env.auditLog(t); !strings.Contains(audit, `"tool.denied"`) {
		t.Fatalf("expected tool.denied audit event, got:\n%s", audit)
	}

	// Remove by ID succeeds and leaves unmanaged line byte-for-byte intact.
	if _, _, err := env.run(t, broker, "", "remove", "--id", id); err != nil {
		t.Fatalf("remove failed: %v", err)
	}
	want := "0 1 * * * echo https://ops:OtherSecret99@unmanaged.example\n"
	if got := env.store(t); got != want {
		t.Fatalf("store after remove = %q, want %q", got, want)
	}
}

func TestCronAddRejectsBrokenConfig(t *testing.T) {
	_, dir := setupCmdHome(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("broken: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	_, configErr := config.Load()
	if configErr == nil {
		t.Fatal("fixture config loaded successfully")
	}
	openWithoutCrontab := func(cmd *cobra.Command) (*cronRuntime, error) {
		rt, err := defaultCronOpener(cmd)
		if err != nil {
			return nil, err
		}
		rt.closeFn()
		return nil, errors.New("cron runtime opened with broken configuration")
	}
	for _, args := range [][]string{
		{"cron", "add", "--name", "fixture", "--schedule", "@daily", "--command", "echo ready"},
		{"cron", "list"},
		{"cron", "show", "--line", "1"},
	} {
		cmd := newCronCommand(openWithoutCrontab)
		cmd.SetArgs(args[1:])
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		want := configErr.Error()
		if args[1] != "add" {
			// Reads say how to skip the broken config.
			want += "; or read without it: cvkeharness cron " + args[1] + " --offline"
		}
		if err := cmd.Execute(); err == nil || err.Error() != want {
			t.Fatalf("%v returned %v, want %v", args, err, want)
		}
	}
}

type cronAuditFailure struct {
	authority.Authority
	kind string
}

func (a cronAuditFailure) Audit(ctx context.Context, event authority.AuditEvent) error {
	if event.Kind == a.kind {
		return errors.New("injected sink failure")
	}
	return a.Authority.Audit(ctx, event)
}

func TestCronCLIAuditFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		kind      string
		decision  approval.Outcome
		profile   sp.Profile
		installed bool
	}{
		{"approval", authority.AuditApprovalDecided, approval.Approved, sp.ProfileReasonable, false},
		{"rejection", authority.AuditApprovalDecided, approval.Rejected, sp.ProfileReasonable, false},
		{"policy denial", authority.AuditToolDenied, approval.Approved, sp.ProfileExtraStrict, false},
		{"outcome", authority.AuditSystemCronOutcome, approval.Approved, sp.ProfileReasonable, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCronCLIEnv(t, "", false, tc.profile)
			env.auth = cronAuditFailure{env.auth, tc.kind}
			out, notice, err := env.run(t, &staticCronBroker{outcome: tc.decision}, "", "add", "--name", "nightly", "--schedule", "0 3 * * *", "--command", "echo ok")
			if tc.installed {
				if err != nil || !strings.Contains(out, "nightly") || !strings.Contains(notice, "audit event not recorded") || env.store(t) == "" {
					t.Fatalf("out=%q warning=%q err=%v", out, notice, err)
				}
			} else {
				if err == nil || !strings.Contains(notice+err.Error(), "injected sink failure") || env.store(t) != "" {
					t.Fatalf("out=%q warning=%q err=%v installed=%v", out, notice, err, env.store(t) != "")
				}
			}
		})
	}
}
