// Tests command-line recovery rules for restoring or continuing interrupted operations.

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

func journalInterruptedCheckpoint(t *testing.T, home string, like recovery.Operation, root string) recovery.Operation {
	t.Helper()
	plan := recovery.Manifest{Version: 1, CreatedAt: time.Now().UTC(), Limits: recovery.DefaultLimits(), Snapshot: &recovery.SnapshotPlan{
		Adapter: "btrfs-subvolume-v1", Action: "checkpoint",
		Config: recovery.SnapshotTarget{Name: "work", Path: root, Store: filepath.Join(filepath.Dir(root), ".cvkeharness-snapshots"), MaxEntries: 10, MaxLogicalBytes: 1024},
	}}
	b, err := json.Marshal(struct {
		Target, Policy string
		Plan           recovery.Manifest
	}{like.Target, like.Policy, plan})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(b)
	manifest, _ := json.Marshal(plan)
	op := recovery.Operation{OperationRecord: recovery.OperationRecord{ID: strings.Repeat("c", 32), Target: like.Target, Policy: like.Policy, Digest: hex.EncodeToString(digest[:])}, Plan: plan}
	store, err := state.Open(filepath.Join(home, config.DirName, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err = store.Exec(context.Background(), `INSERT INTO recovery_operations(id,target,policy,status,digest,manifest,revision,updated_at,problem) VALUES(?,?,?,?,?,?,3,?,'')`,
		op.ID, op.Target, op.Policy, recovery.Unknown, op.Digest, manifest, time.Now().UTC().UnixNano()); err != nil {
		t.Fatal(err)
	}
	return op
}

func breakAuditFallback(t *testing.T, home string) {
	t.Helper()
	path := filepath.Join(home, config.DirName, "audit.jsonl")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryCLIRestoreVersusForwardRules(t *testing.T) {
	home, root := recoveryHome(t, nil)
	path := filepath.Join(root, "app.conf")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	op := prepareViaCLI(t, home, path, "new")
	if _, _, err := runRecovery(t, "", "apply", op.ID, "--confirm", op.Digest); err != nil {
		t.Fatal(err)
	}
	checkpoint := journalInterruptedCheckpoint(t, home, op, root)

	breakAuditFallback(t, home)
	_, _, err := runRecovery(t, "", "recover", checkpoint.ID, "--confirm", checkpoint.Digest)
	if err == nil || !strings.Contains(err.Error(), "audit log") {
		t.Fatalf("forward recover ran without an audited approval: %v", err)
	}
	out, errOut, err := runRecovery(t, "", "recover", op.ID, "--confirm", op.Digest)
	if err != nil || !strings.Contains(out, `"status": "recovered"`) || !strings.Contains(errOut, "warning: audit event not recorded") {
		t.Fatalf("restoration blocked by a failed audit: %v\n%s\n%s", err, out, errOut)
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Fatalf("restored content %q", got)
	}

	cfg, err := config.LoadFromDir(filepath.Join(home, config.DirName))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{sp.SettingFileOverwrite, sp.SettingFileCreate} {
		if err := cfg.Security.SetOverride(id, "deny"); err != nil {
			t.Fatal(err)
		}
	}
	if err := cfg.SaveToDir(filepath.Join(home, config.DirName)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runRecovery(t, "", "recover", checkpoint.ID, "--confirm", checkpoint.Digest); err == nil || !strings.Contains(err.Error(), "policy denies") {
		t.Fatalf("forward recover bypassed a policy deny: %v", err)
	}
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := prepareViaCLI(t, home, path, "newer")
	if _, _, err := runRecovery(t, "", "apply", second.ID, "--confirm", second.Digest); err == nil {
		t.Fatal("apply ran under a deny policy")
	}
	if out, _, err := runRecovery(t, "", "recover", second.ID, "--confirm", second.Digest); err != nil || !strings.Contains(out, `"status": "recovered"`) {
		t.Fatalf("restoration blocked by policy: %v\n%s", err, out)
	}
}
