// Tests that SSH guard heartbeats cannot clear a pending rollback deadline in the journal.

package recovery

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestRecoveryGuardHeartbeatCannotErasePendingDeadline(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "private", "state.db")
	s := openJournal(t, path)
	lease := json.RawMessage(`{"heartbeat":1}`)
	if err := s.putGuard(ctx, "machine", "ssh", lease); err != nil {
		t.Fatal(err)
	}
	got, pending, err := s.guard(ctx, "machine", "ssh")
	if err != nil || string(got) != string(lease) || len(pending) != 0 {
		t.Fatalf("idle guard: %s %s %v", got, pending, err)
	}
	armed := json.RawMessage(`{"id":"operation","deadline":1234}`)
	if err = s.armGuard(ctx, "machine", "ssh", armed); err != nil {
		t.Fatal(err)
	}
	if err = s.armGuard(ctx, "machine", "ssh", json.RawMessage(`{"id":"other"}`)); err == nil {
		t.Fatal("pending deadline overwritten")
	}
	if err = s.putGuard(ctx, "machine", "ssh", json.RawMessage(`{"heartbeat":2}`)); err != nil {
		t.Fatal(err)
	}
	s = openJournal(t, path)
	got, pending, err = s.guard(ctx, "machine", "ssh")
	if err != nil || string(got) != `{"heartbeat":2}` || string(pending) != string(armed) {
		t.Fatalf("persistent guard: %s %s %v", got, pending, err)
	}
	if yes, err := s.guardArmed(ctx, "machine"); err != nil || !yes {
		t.Fatalf("armed lookup: %t %v", yes, err)
	}
	if yes, err := s.guardArmed(ctx, "different-machine"); err != nil || yes {
		t.Fatalf("cross-target lookup: %t %v", yes, err)
	}
	if err = s.clearGuard(ctx, "machine", "ssh", json.RawMessage(`{"id":"other"}`)); err == nil {
		t.Fatal("different operation disarmed watchdog")
	}
	if err = s.clearGuard(ctx, "machine", "ssh", armed); err != nil {
		t.Fatal(err)
	}
	_, pending, err = s.guard(ctx, "machine", "ssh")
	if err != nil || len(pending) != 0 {
		t.Fatalf("cleared guard: %s %v", pending, err)
	}
}
