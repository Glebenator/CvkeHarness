package recovery

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/state"
)

func TestRecoveryWriterReservationBlocksHeartbeatSnapshotUpgrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "state with ?#%", "state.db")
	s, heartbeat := openJournal(t, path), openJournal(t, path)
	if err := heartbeat.putGuard(ctx, "target", "ssh", json.RawMessage(`{"sequence":1}`)); err != nil {
		t.Fatal(err)
	}
	// The evidence writer reads before inserting. A deferred read transaction
	// would let this heartbeat commit, then fail its own upgrade to a write.
	done := make(chan error, 1)
	err := s.store.InTx(ctx, func(tx *state.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM recovery_checks`).Scan(&n); err != nil {
			return err
		}
		go func() { done <- heartbeat.putGuard(ctx, "target", "ssh", json.RawMessage(`{"sequence":2}`)) }()
		select {
		case err := <-done:
			t.Errorf("heartbeat jumped ahead of pending journal writer: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		_, err := tx.Exec(ctx, `UPDATE recovery_guards SET lease=lease WHERE target='target'`)
		return err
	})
	if err != nil {
		t.Fatalf("read-to-write upgrade failed: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	lease, _, err := s.guard(ctx, "target", "ssh")
	if err != nil || string(lease) != `{"sequence":2}` {
		t.Fatalf("heartbeat lost %s %v", lease, err)
	}
}

// Every pooled connection must wait for the writer lock rather than fail
// with SQLITE_BUSY: a second connection is forced by holding the first one in
// an open transaction.
func TestRecoveryBusyTimeoutOnEveryPooledConnection(t *testing.T) {
	j := openJournal(t, filepath.Join(t.TempDir(), "state", "state.db"))
	ctx := context.Background()
	err := j.store.InTx(ctx, func(tx *state.Tx) error {
		var inside, outside int
		if err := tx.QueryRow(ctx, `PRAGMA busy_timeout`).Scan(&inside); err != nil {
			return err
		}
		if err := j.store.QueryRow(ctx, `PRAGMA busy_timeout`).Scan(&outside); err != nil {
			return err
		}
		if inside != 5000 || outside != 5000 {
			t.Errorf("busy_timeout %d/%d, want 5000 on every connection", inside, outside)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryEvidenceAndHeartbeatConcurrentStores(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "state", "state.db")
	s, h := openJournal(t, path), openJournal(t, path)
	op := OperationRecord{ID: "operation", Target: "target", Policy: "policy", Status: "ready", Digest: "digest", Manifest: json.RawMessage(`{}`)}
	if err := s.save(ctx, &op); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 100; i++ {
			if err := h.putGuard(ctx, "target", "ssh", json.RawMessage(`{"live":true}`)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 64; i++ {
		if _, err := s.recordCheck(ctx, op, "probe", json.RawMessage(`{"passed":true}`)); err != nil {
			t.Fatalf("evidence %d: %v", i, err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	checks, err := s.checks(ctx, op.ID)
	if err != nil || len(checks) != 64 {
		t.Fatalf("evidence lost %d %v", len(checks), err)
	}
	for i, c := range checks {
		if c.Sequence != int64(i+1) {
			t.Fatal("sequence gap")
		}
	}
}

// Concurrent compare-and-swap writers on one revision: exactly one wins and
// the journal records one event per successful revision.
func TestRecoveryJournalCompareAndSwapUnderContention(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "state", "state.db")
	j := openJournal(t, path)
	op := OperationRecord{ID: "operation", Target: "target", Policy: "policy", Status: Ready, Digest: "digest", Manifest: json.RawMessage(`{}`)}
	if err := j.save(ctx, &op); err != nil {
		t.Fatal(err)
	}
	const writers = 8
	results := make(chan error, writers)
	for i := 0; i < writers; i++ {
		other := openJournal(t, path)
		go func() {
			mine := op
			mine.Status = Applying
			results <- other.save(ctx, &mine)
		}()
	}
	wins := 0
	for i := 0; i < writers; i++ {
		if err := <-results; err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("%d concurrent writers won the same revision", wins)
	}
	got, err := j.get(ctx, op.ID)
	if err != nil || got.Revision != 2 || got.Status != Applying {
		t.Fatalf("journal after contention: %+v %v", got, err)
	}
}

// Nothing the journal persists may be rewritten by the store's masking hook:
// a manifest that would be altered is refused before it is written.
func TestRecoveryJournalRefusesMaskAlteredValues(t *testing.T) {
	ctx := context.Background()
	j := openJournal(t, filepath.Join(t.TempDir(), "state", "state.db"))
	op := OperationRecord{ID: "operation", Target: "target", Policy: "policy", Status: Ready, Digest: "digest", Manifest: json.RawMessage(`{"path":"/srv/app/conf","password":"hunter2hunter2"}`)}
	if err := j.save(ctx, &op); err == nil {
		t.Fatal("mask-altered manifest persisted")
	}
	if _, err := j.get(ctx, op.ID); err == nil {
		t.Fatal("refused operation row exists")
	}
	op.Manifest = json.RawMessage(`{"entries":[{"path":"/srv/app/conf","before":{"sha256":"` + sum([]byte("x")) + `"}}]}`)
	if err := j.save(ctx, &op); err != nil {
		t.Fatalf("digest-only manifest refused: %v", err)
	}
	got, err := j.get(ctx, op.ID)
	if err != nil || string(got.Manifest) != string(op.Manifest) || got.Digest != op.Digest {
		t.Fatalf("journal did not round-trip byte-exactly: %s %v", got.Manifest, err)
	}
}
