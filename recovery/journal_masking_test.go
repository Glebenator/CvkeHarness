package recovery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

// uniqueLiteral returns a fresh literal no other test can contain.
func uniqueLiteral(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "zqmask" + hex.EncodeToString(b)
}

// A secret resolved after an operation was prepared can match one of its
// reviewed paths. The process-wide registry then masks that path in every
// later write, but the immutable manifest was stored once at preparation
// and no status transition may depend on it: an interrupted apply must
// still reconcile and recover.
func TestLaterSecretCannotBlockReconcileOrRecovery(t *testing.T) {
	e, root := fixture(t)
	marker := uniqueLiteral(t)
	a, b := filepath.Join(root, marker+"-a"), filepath.Join(root, marker+"-b")
	put(t, a, "a0")
	put(t, b, "b0")
	op := prepare(t, e, Change{Action: "replace", Path: a, Content: "a1"}, Change{Action: "replace", Path: b, Content: "b1"})
	crash := errors.New("process died")
	e.fault = func(stage string, i int) error {
		if stage == "applied" && i == 0 {
			return crash
		}
		return nil
	}
	ctx := context.Background()
	if _, err := e.Apply(ctx, op.ID, op.Digest); !errors.Is(err, crash) {
		t.Fatal(err)
	}
	e.fault = nil
	content(t, a, "a1")
	if !secrets.RegisterLiteral(op.ID[:12]) || secrets.Mask(op.ID) == op.ID || !secrets.RegisterLiteral(marker) || secrets.Mask(a) == a {
		t.Fatal("literal not registered")
	}
	if _, err := e.journal.recordCheck(ctx, op.OperationRecord, "audit-test", []byte(`{"ready":true}`)); err == nil {
		t.Fatal("a stale operation revision accepted a measurement")
	}
	op, err := e.Inspect(ctx, op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.journal.recordCheck(ctx, op.OperationRecord, "audit-test", []byte(`{"ready":true}`)); err != nil {
		t.Fatalf("measurement write after secret registration: %v", err)
	}
	op, err = e.Reconcile(ctx, op.ID)
	if err != nil || op.Status != Unknown {
		t.Fatalf("reconcile: %s %v", op.Status, err)
	}
	op, err = e.Recover(ctx, op.ID, op.Digest)
	if err != nil || op.Status != Recovered {
		t.Fatalf("recover: %s %v", op.Status, err)
	}
	content(t, a, "a0")
	content(t, b, "b0")
	if got, err := e.Inspect(ctx, op.ID); err != nil || got.Status != Recovered || got.Plan.Entries[0].Path != a {
		t.Fatalf("journal after masking: %+v %v", got.OperationRecord, err)
	}
	var events int64
	if err = e.journal.store.QueryRow(ctx, "SELECT COUNT(*) FROM recovery_events WHERE operation_id=?", op.ID).Scan(&events); err != nil || events != op.Revision {
		t.Fatalf("recorded events = %d, revision = %d, err = %v", events, op.Revision, err)
	}

}

// Preparation is the ingestion point: a plan whose stored form masking
// would alter is refused there, with a clear message, before any asset or
// journal row exists.
func TestPrepareRefusesPlanMaskingWouldAlter(t *testing.T) {
	e, root := fixture(t)
	marker := uniqueLiteral(t)
	secrets.RegisterLiteral(marker)
	p := filepath.Join(root, marker)
	put(t, p, "x")
	_, err := e.Prepare(context.Background(), Request{Changes: []Change{{Action: "replace", Path: p, Content: "y"}}})
	if !errors.Is(err, errMasked) || !strings.Contains(err.Error(), "secret masking") {
		t.Fatalf("masked plan accepted: %v", err)
	}
	if ops, err := e.List(context.Background()); err != nil || len(ops) != 0 {
		t.Fatalf("refused plan journaled: %v %v", ops, err)
	}
}

// The same holds for a fleet batch: its immutable plan was stored when it
// was prepared, and dispatch/repair evidence is written in a typed form
// that a later registration cannot alter.
func TestLaterSecretCannotBlockFleetRecovery(t *testing.T) {
	f := makeFleet(t, 2)
	b := f.prepare(t)
	ctx := context.Background()
	crash := errors.New("process died")
	f.controller.fault = func(stage string, i int) error {
		if stage == "fleet_recorded" && i == 0 {
			return crash
		}
		return nil
	}
	if _, err := f.controller.ApplyBatch(ctx, b.ID, b.Digest); !errors.Is(err, crash) {
		t.Fatal(err)
	}
	f.controller.fault = nil
	content(t, f.paths[0], "changed")
	// Every path of this test (targets and remote manifests) contains the
	// per-test temporary directory name.
	marker := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(f.paths[0]))))
	if !secrets.RegisterLiteral(b.ID[:12]) || secrets.Mask(b.ID) == b.ID || !secrets.RegisterLiteral(marker) || secrets.Mask(f.paths[0]) == f.paths[0] {
		t.Fatalf("literal %q not registered", marker)
	}
	b, err := f.controller.ReconcileBatch(ctx, b.ID)
	if err != nil || b.Status != FleetStopped || b.Outcomes[0].State != Committed {
		t.Fatalf("reconcile: %s %+v %v", b.Status, b.Outcomes, err)
	}
	b, err = f.controller.RecoverBatch(ctx, b.ID, b.Digest)
	if err != nil || b.Status != Recovered {
		t.Fatalf("recover: %s %v", b.Status, err)
	}
	content(t, f.paths[0], "original")
	if got, err := f.controller.InspectBatch(ctx, b.ID); err != nil || got.Status != Recovered {
		t.Fatalf("batch after masking: %s %v", got.Status, err)
	}
}
