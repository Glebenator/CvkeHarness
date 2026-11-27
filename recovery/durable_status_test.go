package recovery

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// failUpdates makes every later status write to table fail, while reads
// keep working.
func failUpdates(t *testing.T, e *Engine, table string) {
	t.Helper()
	if _, err := e.journal.store.Exec(context.Background(), `CREATE TRIGGER fail_`+table+` BEFORE UPDATE ON `+table+` BEGIN SELECT RAISE(ABORT, 'injected journal failure'); END`); err != nil {
		t.Fatal(err)
	}
}

// A failed journal write must leave the returned operation at its last
// durable state: callers audit and display that status as the outcome.
func TestFailedSaveReportsLastDurableStatus(t *testing.T) {
	e, root := fixture(t)
	ctx := context.Background()
	p := filepath.Join(root, "config")
	put(t, p, "old")
	op := prepare(t, e, Change{Action: "replace", Path: p, Content: "new"})
	failUpdates(t, e, "recovery_operations")
	got, err := e.Apply(ctx, op.ID, op.Digest)
	if err == nil || got.Status != Ready || got.Revision != op.Revision {
		t.Fatalf("apply reported %s (revision %d) after a failed write: %v", got.Status, got.Revision, err)
	}
	if got, err = e.Recover(ctx, op.ID, op.Digest); err == nil || got.Status != Ready {
		t.Fatalf("recover reported %s after a failed write: %v", got.Status, err)
	}
	content(t, p, "old")
	if got, err = e.Inspect(ctx, op.ID); err != nil || got.Status != Ready {
		t.Fatalf("journal: %s %v", got.Status, err)
	}
}

func TestFailedBatchSaveReportsLastDurableProgress(t *testing.T) {
	f := makeFleet(t, 1)
	b := f.prepare(t)
	failUpdates(t, f.controller, "recovery_batches")
	got, err := f.controller.ApplyBatch(context.Background(), b.ID, b.Digest)
	if err == nil || got.Status != Ready || got.Outcomes[0].Dispatched || got.Outcomes[0].State != Ready {
		t.Fatalf("batch reported %s %+v after a failed write: %v", got.Status, got.Outcomes, err)
	}
	content(t, f.paths[0], "original")
}

func TestVerificationAndJournalFailuresAreBothReported(t *testing.T) {
	for _, restore := range []bool{false, true} {
		name, checkpoint, status := "apply", "verifying", Verifying
		if restore {
			name, checkpoint, status = "recover", "restored", RollingBack
		}
		t.Run(name, func(t *testing.T) {
			e, root := fixture(t)
			ctx := t.Context()
			path := filepath.Join(root, "config")
			put(t, path, "old")
			op := prepare(t, e, Change{Action: "replace", Path: path, Content: "new"})
			run := e.Apply
			if restore {
				if _, err := e.Apply(ctx, op.ID, op.Digest); err != nil {
					t.Fatal(err)
				}
				run = e.Recover
			}
			e.fault = func(stage string, _ int) error {
				if stage == checkpoint {
					put(t, path, "drift")
					failUpdates(t, e, "recovery_operations")
				}
				return nil
			}
			got, err := run(ctx, op.ID, op.Digest)
			if got.Status != status || err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "injected journal failure") {
				t.Fatalf("status %s, err %v", got.Status, err)
			}
		})
	}
}
