package recovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/state"
)

// OperationRecord is the journal row of one operation. It contains no file
// contents: private original/candidate files live in the recovery asset
// directory beside the database. Revision provides compare-and-swap writes.
type OperationRecord struct {
	ID        string          `json:"id"`
	Target    string          `json:"target"`
	Policy    string          `json:"policy"`
	Status    string          `json:"status"`
	Digest    string          `json:"digest"`
	Manifest  json.RawMessage `json:"manifest"`
	Revision  int64           `json:"revision"`
	UpdatedAt time.Time       `json:"updated_at"`
	Problem   string          `json:"problem,omitempty"`
}

// Check stores one bounded executor measurement, separate from the
// immutable authorization manifest. No file contents or command output.
type Check struct {
	Sequence   int64           `json:"sequence"`
	Revision   int64           `json:"revision"`
	Kind       string          `json:"kind"`
	ObservedAt time.Time       `json:"observed_at"`
	Evidence   json.RawMessage `json:"evidence"`
}

// BatchRecord separates an immutable reviewed fleet plan from mutable,
// revisioned dispatch/repair evidence.
type BatchRecord struct {
	ID        string          `json:"id"`
	Target    string          `json:"target"`
	Policy    string          `json:"policy"`
	Digest    string          `json:"digest"`
	Manifest  json.RawMessage `json:"manifest"`
	Progress  json.RawMessage `json:"progress"`
	Status    string          `json:"status"`
	Problem   string          `json:"problem,omitempty"`
	Revision  int64           `json:"revision"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// BatchClaim binds a target operation to exactly one batch, so budgets cannot
// be reset by wrapping the same target operation in another batch.
type BatchClaim struct{ Target, OperationID string }

// Migration is the recovery domain's schema history (state.Migrate). Steps are
// append-only.
var Migration = state.Migration{Domain: "recovery", Steps: []state.Step{state.SQL(
	`CREATE TABLE recovery_operations (
	 id TEXT PRIMARY KEY, target TEXT NOT NULL, policy TEXT NOT NULL,
	 status TEXT NOT NULL, digest TEXT NOT NULL, manifest BLOB NOT NULL,
	 revision INTEGER NOT NULL, updated_at TEXT NOT NULL, problem TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE TABLE recovery_events (
	 operation_id TEXT NOT NULL REFERENCES recovery_operations(id),
	 revision INTEGER NOT NULL, status TEXT NOT NULL, at TEXT NOT NULL,
	 PRIMARY KEY(operation_id, revision)
	)`,
	`CREATE TABLE recovery_checks (
	 operation_id TEXT NOT NULL REFERENCES recovery_operations(id),
	 sequence INTEGER NOT NULL, revision INTEGER NOT NULL,
	 kind TEXT NOT NULL, observed_at TEXT NOT NULL, evidence BLOB NOT NULL,
	 PRIMARY KEY(operation_id, sequence)
	)`,
	`CREATE TABLE recovery_guards (
	 target TEXT NOT NULL, name TEXT NOT NULL, lease BLOB NOT NULL,
	 pending BLOB, PRIMARY KEY(target,name)
	)`,
	`CREATE TABLE recovery_batches (
	 id TEXT PRIMARY KEY, target TEXT NOT NULL, policy TEXT NOT NULL,
	 digest TEXT NOT NULL, manifest BLOB NOT NULL, progress BLOB NOT NULL,
	 status TEXT NOT NULL, problem TEXT NOT NULL, revision INTEGER NOT NULL,
	 updated_at TEXT NOT NULL
	)`,
	`CREATE TABLE recovery_batch_claims (
	 target TEXT NOT NULL, operation_id TEXT NOT NULL, batch_id TEXT NOT NULL,
	 PRIMARY KEY(target,operation_id)
	)`,
	`CREATE TABLE recovery_batch_events (
	 batch_id TEXT NOT NULL, revision INTEGER NOT NULL, status TEXT NOT NULL,
	 progress BLOB NOT NULL, at TEXT NOT NULL, PRIMARY KEY(batch_id,revision)
	)`,
)}}

// journal persists recovery state through the v2 state store. Every write
// goes through the store's masking hook (secrets.Mask on every bound text
// argument, WHERE values included). The journal never needs that hook to
// change anything: manifests, evidence and keys are digests, identities,
// paths and bounded metadata, and Inspect recomputes the plan digest over
// the manifest, so a value the mask would rewrite would make a journaled plan
// unverifiable (and a compare-and-swap key unmatchable). stable refuses such
// a write up front with a clear error instead.
type journal struct{ store *state.Store }

func newJournal(ctx context.Context, store *state.Store) (*journal, error) {
	if store == nil {
		return nil, errors.New("recovery requires a persistent state database")
	}
	if err := store.Migrate(ctx, Migration); err != nil {
		return nil, err
	}
	return &journal{store: store}, nil
}

// errMasked reports a journal value that secret masking would alter.
var errMasked = errors.New("recovery journal refuses a value that secret masking would alter (a path, name or evidence field looks like a credential); rename it or keep it out of recovery scope")

// stable verifies that the store's write-path masking leaves every text
// argument byte-identical.
func stable(args ...any) error {
	for _, arg := range args {
		var text string
		switch v := arg.(type) {
		case string:
			text = v
		case []byte:
			text = string(v)
		case json.RawMessage:
			text = string(v)
		default:
			continue
		}
		if secrets.Mask(text) != text {
			return errMasked
		}
	}
	return nil
}

func (j *journal) exec(ctx context.Context, tx *state.Tx, query string, args ...any) (sql.Result, error) {
	if err := stable(args...); err != nil {
		return nil, err
	}
	if tx != nil {
		return tx.Exec(ctx, query, args...)
	}
	return j.store.Exec(ctx, query, args...)
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func oneRow(result sql.Result, err error, conflict string) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New(conflict)
	}
	return nil
}

func (j *journal) recordCheck(ctx context.Context, op OperationRecord, kind string, evidence json.RawMessage) (Check, error) {
	if op.ID == "" || len(kind) > 64 || len(evidence) > 64<<10 || !json.Valid(evidence) {
		return Check{}, fmt.Errorf("invalid recovery check")
	}
	out := Check{Revision: op.Revision, Kind: kind, ObservedAt: time.Now().UTC(), Evidence: evidence}
	err := j.store.InTx(ctx, func(tx *state.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(sequence),0)+1 FROM recovery_checks WHERE operation_id=?`, op.ID).Scan(&out.Sequence); err != nil {
			return err
		}
		if out.Sequence > 128 {
			return fmt.Errorf("operation measurement limit exceeded; prepare a new reviewed operation")
		}
		result, err := j.exec(ctx, tx, `INSERT INTO recovery_checks(operation_id,sequence,revision,kind,observed_at,evidence) SELECT id,?,?,?,?,? FROM recovery_operations WHERE id=? AND revision=? AND digest=?`,
			out.Sequence, op.Revision, kind, stamp(out.ObservedAt), []byte(evidence), op.ID, op.Revision, op.Digest)
		return oneRow(result, err, "recovery operation changed before measurement could be recorded")
	})
	return out, err
}

func (j *journal) checks(ctx context.Context, id string) ([]Check, error) {
	rows, err := j.store.Query(ctx, `SELECT sequence,revision,kind,observed_at,evidence FROM recovery_checks WHERE operation_id=? ORDER BY sequence LIMIT 128`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var checks []Check
	for rows.Next() {
		var c Check
		var observed string
		if err = rows.Scan(&c.Sequence, &c.Revision, &c.Kind, &observed, &c.Evidence); err != nil {
			return nil, err
		}
		if c.ObservedAt, err = time.Parse(time.RFC3339Nano, observed); err != nil {
			return nil, err
		}
		checks = append(checks, c)
	}
	return checks, rows.Err()
}

// save inserts (revision 0) or compare-and-swaps the operation row and
// appends a status event in one transaction.
func (j *journal) save(ctx context.Context, op *OperationRecord) error {
	if op.ID == "" || op.Target == "" || op.Status == "" || !json.Valid(op.Manifest) {
		return fmt.Errorf("invalid recovery record")
	}
	now := time.Now().UTC()
	next := op.Revision + 1
	err := j.store.InTx(ctx, func(tx *state.Tx) error {
		if op.Revision == 0 {
			if _, err := j.exec(ctx, tx, `INSERT INTO recovery_operations(id,target,policy,status,digest,manifest,revision,updated_at,problem) VALUES(?,?,?,?,?,?,?,?,?)`,
				op.ID, op.Target, op.Policy, op.Status, op.Digest, []byte(op.Manifest), next, stamp(now), op.Problem); err != nil {
				return err
			}
		} else {
			result, err := j.exec(ctx, tx, `UPDATE recovery_operations SET status=?, manifest=?, revision=?, updated_at=?, problem=? WHERE id=? AND revision=? AND target=? AND policy=? AND digest=?`,
				op.Status, []byte(op.Manifest), next, stamp(now), op.Problem, op.ID, op.Revision, op.Target, op.Policy, op.Digest)
			if err := oneRow(result, err, "recovery journal changed concurrently"); err != nil {
				return err
			}
		}
		_, err := j.exec(ctx, tx, `INSERT INTO recovery_events(operation_id,revision,status,at) VALUES(?,?,?,?)`, op.ID, next, op.Status, stamp(now))
		return err
	})
	if err != nil {
		return err
	}
	op.Revision, op.UpdatedAt = next, now
	return nil
}

const operationColumns = `id,target,policy,status,digest,manifest,revision,updated_at,problem`

func (j *journal) get(ctx context.Context, id string) (OperationRecord, error) {
	return scanOperation(j.store.QueryRow(ctx, `SELECT `+operationColumns+` FROM recovery_operations WHERE id=?`, id))
}

func (j *journal) list(ctx context.Context) ([]OperationRecord, error) {
	rows, err := j.store.Query(ctx, `SELECT `+operationColumns+` FROM recovery_operations ORDER BY updated_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ops := []OperationRecord{}
	for rows.Next() {
		op, err := scanOperation(rows)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	return ops, rows.Err()
}

func scanOperation(row interface{ Scan(...any) error }) (OperationRecord, error) {
	var op OperationRecord
	var at string
	err := row.Scan(&op.ID, &op.Target, &op.Policy, &op.Status, &op.Digest, &op.Manifest, &op.Revision, &at, &op.Problem)
	if err != nil {
		return op, err
	}
	op.UpdatedAt, err = time.Parse(time.RFC3339Nano, at)
	return op, err
}

func (j *journal) guardArmed(ctx context.Context, target string) (bool, error) {
	var n int
	err := j.store.QueryRow(ctx, `SELECT COUNT(*) FROM recovery_guards WHERE target=? AND pending IS NOT NULL`, target).Scan(&n)
	return n != 0, err
}

// putGuard writes the watchdog lease. The lease and the pending deadline are
// separate durable fields: a heartbeat never erases an armed operation,
// including after restart.
func (j *journal) putGuard(ctx context.Context, target, name string, lease json.RawMessage) error {
	if target == "" || name == "" || len(name) > 64 || len(lease) > 16<<10 || !json.Valid(lease) {
		return fmt.Errorf("invalid recovery guard lease")
	}
	_, err := j.exec(ctx, nil, `INSERT INTO recovery_guards(target,name,lease) VALUES(?,?,?) ON CONFLICT(target,name) DO UPDATE SET lease=excluded.lease`, target, name, []byte(lease))
	return err
}

func (j *journal) guard(ctx context.Context, target, name string) (lease, pending json.RawMessage, err error) {
	var leaseBytes, pendingBytes []byte
	err = j.store.QueryRow(ctx, `SELECT lease,pending FROM recovery_guards WHERE target=? AND name=?`, target, name).Scan(&leaseBytes, &pendingBytes)
	return leaseBytes, pendingBytes, err
}

func (j *journal) armGuard(ctx context.Context, target, name string, pending json.RawMessage) error {
	if len(pending) > 16<<10 || !json.Valid(pending) {
		return fmt.Errorf("invalid pending guard operation")
	}
	result, err := j.exec(ctx, nil, `UPDATE recovery_guards SET pending=? WHERE target=? AND name=? AND pending IS NULL`, []byte(pending), target, name)
	return oneRow(result, err, "guard unavailable or already armed")
}

func (j *journal) clearGuard(ctx context.Context, target, name string, expected json.RawMessage) error {
	if !json.Valid(expected) {
		return fmt.Errorf("invalid pending guard receipt")
	}
	result, err := j.exec(ctx, nil, `UPDATE recovery_guards SET pending=NULL WHERE target=? AND name=? AND pending=?`, target, name, []byte(expected))
	return oneRow(result, err, "pending guard operation changed")
}

func (j *journal) saveBatch(ctx context.Context, b *BatchRecord, claims []BatchClaim) error {
	if b.ID == "" || !json.Valid(b.Manifest) || !json.Valid(b.Progress) || len(b.Manifest) > 64<<20 || len(b.Progress) > 64<<10 {
		return fmt.Errorf("invalid recovery batch")
	}
	next, now := b.Revision+1, time.Now().UTC()
	err := j.store.InTx(ctx, func(tx *state.Tx) error {
		if b.Revision == 0 {
			if len(claims) < 1 || len(claims) > 32 {
				return fmt.Errorf("batch requires bounded target claims")
			}
			for _, c := range claims {
				if _, err := j.exec(ctx, tx, `INSERT INTO recovery_batch_claims(target,operation_id,batch_id) VALUES(?,?,?)`, c.Target, c.OperationID, b.ID); err != nil {
					return fmt.Errorf("target operation already belongs to a batch: %w", err)
				}
			}
			if _, err := j.exec(ctx, tx, `INSERT INTO recovery_batches(id,target,policy,digest,manifest,progress,status,problem,revision,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
				b.ID, b.Target, b.Policy, b.Digest, []byte(b.Manifest), []byte(b.Progress), b.Status, b.Problem, next, stamp(now)); err != nil {
				return err
			}
		} else {
			if len(claims) != 0 {
				return fmt.Errorf("cannot alter batch claims")
			}
			result, err := j.exec(ctx, tx, `UPDATE recovery_batches SET progress=?,status=?,problem=?,revision=?,updated_at=? WHERE id=? AND revision=? AND target=? AND policy=? AND digest=? AND manifest=?`,
				[]byte(b.Progress), b.Status, b.Problem, next, stamp(now), b.ID, b.Revision, b.Target, b.Policy, b.Digest, []byte(b.Manifest))
			if err := oneRow(result, err, "batch changed concurrently or immutable plan changed"); err != nil {
				return err
			}
		}
		_, err := j.exec(ctx, tx, `INSERT INTO recovery_batch_events(batch_id,revision,status,progress,at) VALUES(?,?,?,?,?)`, b.ID, next, b.Status, []byte(b.Progress), stamp(now))
		return err
	})
	if err != nil {
		return err
	}
	b.Revision, b.UpdatedAt = next, now
	return nil
}

const batchColumns = `id,target,policy,digest,manifest,progress,status,problem,revision,updated_at`

func (j *journal) getBatch(ctx context.Context, id string) (BatchRecord, error) {
	return scanBatch(j.store.QueryRow(ctx, `SELECT `+batchColumns+` FROM recovery_batches WHERE id=?`, id))
}

func (j *journal) listBatches(ctx context.Context) ([]BatchRecord, error) {
	rows, err := j.store.Query(ctx, `SELECT `+batchColumns+` FROM recovery_batches ORDER BY updated_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BatchRecord{}
	for rows.Next() {
		b, err := scanBatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func scanBatch(row interface{ Scan(...any) error }) (BatchRecord, error) {
	var b BatchRecord
	var at string
	err := row.Scan(&b.ID, &b.Target, &b.Policy, &b.Digest, &b.Manifest, &b.Progress, &b.Status, &b.Problem, &b.Revision, &at)
	if err != nil {
		return b, err
	}
	b.UpdatedAt, err = time.Parse(time.RFC3339Nano, at)
	return b, err
}
