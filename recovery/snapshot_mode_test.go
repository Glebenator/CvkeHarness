package recovery

import (
	"context"
	"errors"
	"testing"
)

// Finishing an interrupted checkpoint creates (or completes) the checkpoint:
// forward work, never "restoring prior state". The restore-only entry point
// refuses it without touching the journal; the classification says so.
func TestSnapshotRecoveryDistinguishesForwardWork(t *testing.T) {
	e, root := fixture(t)
	ctx := context.Background()
	op, err := newSnapshotOperation(e, SnapshotPlan{Adapter: "btrfs-subvolume-v1", Action: "checkpoint", Config: SnapshotTarget{Name: "work", Path: root}})
	if err != nil {
		t.Fatal(err)
	}
	if err = e.save(ctx, &op, Ready, ""); err != nil {
		t.Fatal(err)
	}
	if err = e.save(ctx, &op, Unknown, "interrupted"); err != nil {
		t.Fatal(err)
	}
	forward, err := e.SnapshotResumeForward(ctx, op.ID, op.Digest)
	if err != nil || !forward {
		t.Fatalf("checkpoint resume classified as restoration: %t %v", forward, err)
	}
	got, err := e.RecoverSnapshot(ctx, op.ID, op.Digest)
	if !errors.Is(err, ErrForwardWork) || got.Status != Unknown || got.Revision != op.Revision {
		t.Fatalf("restore-only recovery finished forward work: %s %v", got.Status, err)
	}
	if _, err = e.SnapshotResumeForward(ctx, op.ID, "0000"); err == nil {
		t.Fatal("classification without the exact digest")
	}
}
