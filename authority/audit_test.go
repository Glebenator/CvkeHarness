// Tests audit file fallback and best-effort auditing for grants.

package authority

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAuditFallback(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	ctx := context.Background()
	event := AuditEvent{
		Kind:       AuditApprovalDecided,
		ActionKind: "token=abc123",
		Target:     "host\x1b[31m\u202e\x00\n_PID=12",
		Decision:   "password=xyz123",
		Reason:     "-----BEGIN PRIVATE KEY-----\nprivate bytes\n-----END PRIVATE KEY-----",
		GrantID:    "Authorization: Bearer dispatch-value",
	}
	for range 2 {
		if err := a.Audit(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(filepath.Dir(store.Path()), auditFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("audit permissions = %o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) != 3 || lines[2] != "" {
		t.Fatalf("expected two complete JSONL records, got %q", data)
	}
	for _, line := range lines[:2] {
		var got AuditEvent
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatal(err)
		}
		if got.Kind != AuditApprovalDecided || !got.Time.Equal(testTime) || got.Target != "host _PID=12" {
			t.Errorf("unexpected audit record: %+v", got)
		}
		for _, word := range []string{"abc123", "xyz123", "private bytes", "dispatch-value"} {
			if strings.Contains(line, word) {
				t.Errorf("audit did not mask %q", word)
			}
		}
	}
	if err := a.Audit(ctx, AuditEvent{Kind: "unregistered.event"}); err == nil {
		t.Fatal("unknown audit kind accepted")
	}
}

func TestGrantAuditBestEffort(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	if err := os.Mkdir(filepath.Join(filepath.Dir(store.Path()), auditFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := a.Audit(context.Background(), AuditEvent{Kind: AuditToolDenied}); err == nil {
		t.Fatal("explicit audit did not report sink failure")
	}
	mint(t, a, testScope(), MaxGrantTTL)
	assertConsumed(t, a, testScope(), true)
	assertConsumed(t, a, testScope(), false)
}
