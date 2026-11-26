package recovery

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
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
	ID       string          `json:"id"`
	Target   string          `json:"target"`
	Policy   string          `json:"policy"`
	Digest   string          `json:"digest"`
	Manifest json.RawMessage `json:"manifest"`
	// Progress is the journaled dispatch/repair evidence: one integer tuple
	// per entry (see encodeOutcomes).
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
// append-only. Status and timestamp columns hold integers (status codes and
// Unix nanoseconds; SQLite keeps them in the TEXT-affinity columns as their
// decimal text).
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

// journal persists recovery state through the v2 state store, whose every
// write goes through a masking hook (secrets.Mask on each bound text
// argument, WHERE values included). The process-wide secret registry can
// gain literals at any time (a secret resolved after an operation was
// prepared), so the journal is laid out so that a later registration can
// never make a status write fail or alter state a decision depends on:
//
//   - Immutable inputs (an operation manifest, a batch plan and its target
//     claims) are validated once, at ingestion, and written once, by the
//     INSERT that creates the row: stable refuses that write up front when
//     masking would alter it. No later statement re-submits them, not even
//     as a compare-and-swap key. Inspect recomputes the plan digest over
//     the stored bytes, which masking never rewrites after the fact.
//   - Every status transition binds only values masking cannot change or
//     whose change is harmless: status codes, revisions, Unix-nanosecond
//     timestamps and integer progress tuples (never masked), the hex row ID
//     as the compare-and-swap key, and the engine's own fixed problem text,
//     which is display-only (nothing parses it; output boundaries mask it).
//   - New evidence (checks) and a newly armed SSH guard are ingested values,
//     validated with stable when recorded. Clearing a guard compares its
//     stored receipt in Go, never through a masked WHERE value.
//
// The manifest is kept as the JSON the digest covers rather than hex/base64
// text or a separate file: a registered literal made of the encoding's
// alphabet occurs in an encoded blob as readily as in JSON, and a file is a
// second artifact to make durable and verify, whereas bytes the store wrote
// once are exact and digest-checked on every read.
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

// errMasked reports an ingested value that secret masking would alter.
var errMasked = errors.New("recovery refuses to record this plan or evidence: secret masking would alter its stored form (a path, name or content matches a registered secret); rename it or keep it out of recovery scope")

// stable verifies that the store's write-path masking leaves every text
// argument byte-identical. It guards ingested values only.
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
	if tx != nil {
		return tx.Exec(ctx, query, args...)
	}
	return j.store.Exec(ctx, query, args...)
}

// statusCodes are the journaled forms of the closed set of operation and
// batch statuses. Codes are append-only.
var statusCodes = map[string]int64{
	Preparing: 1, Ready: 2, Applying: 3, Verifying: 4, Committed: 5, Unknown: 6,
	RollingBack: 7, Recovered: 8, RecoveryFailed: 9, PreparationFailed: 10,
	Validating: 11, ValidationFailed: 12, SSHArmed: 13, AwaitingConfirmation: 14,
	FleetStopped: 15,
}

var statusNames = func() map[int64]string {
	out := make(map[int64]string, len(statusCodes))
	for name, code := range statusCodes {
		out[code] = name
	}
	return out
}()

// KnownStatus reports whether s is one of the closed set of statuses.
func KnownStatus(s string) bool { _, ok := statusCodes[s]; return ok }

func statusCode(status string) (int64, error) {
	if code, ok := statusCodes[status]; ok {
		return code, nil
	}
	return 0, fmt.Errorf("invalid recovery status %q", status)
}

// parseStatus reads a journaled status column: a code, or a status name in
// rows written before codes existed.
func parseStatus(raw string) (string, error) {
	if code, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if name, ok := statusNames[code]; ok {
			return name, nil
		}
	} else if KnownStatus(raw) {
		return raw, nil
	}
	return "", fmt.Errorf("invalid journaled recovery status")
}

// stampNS is the journaled form of a timestamp.
func stampNS(t time.Time) int64 { return t.UTC().UnixNano() }

// parseStamp reads a journaled timestamp: Unix nanoseconds, or RFC 3339 in
// rows written before integer stamps.
func parseStamp(raw string) (time.Time, error) {
	if ns, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Unix(0, ns).UTC(), nil
	}
	return time.Parse(time.RFC3339Nano, raw)
}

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
	if err := stable(kind, evidence); err != nil {
		return Check{}, err
	}
	out := Check{Revision: op.Revision, Kind: kind, ObservedAt: time.Now().UTC(), Evidence: evidence}
	err := j.store.InTx(ctx, func(tx *state.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(sequence),0)+1 FROM recovery_checks WHERE operation_id=?`, op.ID).Scan(&out.Sequence); err != nil {
			return err
		}
		if out.Sequence > 128 {
			return fmt.Errorf("operation measurement limit exceeded; prepare a new reviewed operation")
		}
		result, err := j.exec(ctx, tx, `INSERT INTO recovery_checks(operation_id,sequence,revision,kind,observed_at,evidence) SELECT id,?,?,?,?,? FROM recovery_operations WHERE id=? AND revision=?`,
			out.Sequence, op.Revision, kind, stampNS(out.ObservedAt), []byte(evidence), op.ID, op.Revision)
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
		if c.ObservedAt, err = parseStamp(observed); err != nil {
			return nil, err
		}
		checks = append(checks, c)
	}
	return checks, rows.Err()
}

// save records status/problem for op: an INSERT of the whole immutable row
// at revision 0, otherwise a compare-and-swap of the status alone. Both
// append a status event in the same transaction. op changes only when the
// write is durable, so a caller always holds the last persisted state.
func (j *journal) save(ctx context.Context, op *OperationRecord, status, problem string) error {
	code, err := statusCode(status)
	if err != nil {
		return err
	}
	if op.ID == "" || op.Target == "" || !json.Valid(op.Manifest) {
		return fmt.Errorf("invalid recovery record")
	}
	if op.Revision == 0 {
		if err = stable(op.ID, op.Target, op.Policy, op.Digest, op.Manifest); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	next := op.Revision + 1
	err = j.store.InTx(ctx, func(tx *state.Tx) error {
		if op.Revision == 0 {
			if _, err := j.exec(ctx, tx, `INSERT INTO recovery_operations(id,target,policy,status,digest,manifest,revision,updated_at,problem) VALUES(?,?,?,?,?,?,?,?,?)`,
				op.ID, op.Target, op.Policy, code, op.Digest, []byte(op.Manifest), next, stampNS(now), problem); err != nil {
				return err
			}
		} else {
			result, err := j.exec(ctx, tx, `UPDATE recovery_operations SET status=?, revision=?, updated_at=?, problem=? WHERE id=? AND revision=?`,
				code, next, stampNS(now), problem, op.ID, op.Revision)
			if err := oneRow(result, err, "recovery journal changed concurrently"); err != nil {
				return err
			}
		}
		_, err := j.exec(ctx, tx, `INSERT INTO recovery_events(operation_id,revision,status,at) VALUES(?,?,?,?)`, op.ID, next, code, stampNS(now))
		return err
	})
	if err != nil {
		return err
	}
	op.Status, op.Problem, op.Revision, op.UpdatedAt = status, problem, next, now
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
	var status, at string
	err := row.Scan(&op.ID, &op.Target, &op.Policy, &status, &op.Digest, &op.Manifest, &op.Revision, &at, &op.Problem)
	if err != nil {
		return op, err
	}
	if op.Status, err = parseStatus(status); err != nil {
		return op, err
	}
	op.UpdatedAt, err = parseStamp(at)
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
	if err := stable(target, name, lease); err != nil {
		return err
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
	if err := stable(target, name, pending); err != nil {
		return err
	}
	result, err := j.exec(ctx, nil, `UPDATE recovery_guards SET pending=? WHERE target=? AND name=? AND pending IS NULL`, []byte(pending), target, name)
	return oneRow(result, err, "guard unavailable or already armed")
}

// clearGuard disarms the pending receipt expected. The receipt is compared
// here rather than bound into the UPDATE: it was written when the guard was
// armed, and a secret registered since then must not make restoration
// unable to disarm it.
func (j *journal) clearGuard(ctx context.Context, target, name string, expected json.RawMessage) error {
	if !json.Valid(expected) {
		return fmt.Errorf("invalid pending guard receipt")
	}
	return j.store.InTx(ctx, func(tx *state.Tx) error {
		var pending []byte
		if err := tx.QueryRow(ctx, `SELECT pending FROM recovery_guards WHERE target=? AND name=?`, target, name).Scan(&pending); err != nil {
			return fmt.Errorf("pending guard operation changed: %w", err)
		}
		if pending == nil || !bytes.Equal(pending, expected) {
			return errors.New("pending guard operation changed")
		}
		result, err := j.exec(ctx, tx, `UPDATE recovery_guards SET pending=NULL WHERE target=? AND name=? AND pending IS NOT NULL`, target, name)
		return oneRow(result, err, "pending guard operation changed")
	})
}

// saveBatch records status/problem/progress for b: an INSERT of the whole
// immutable row and its claims at revision 0, otherwise a compare-and-swap
// of the typed progress and status. b changes only when the write is
// durable.
func (j *journal) saveBatch(ctx context.Context, b *BatchRecord, status, problem string, progress json.RawMessage, claims []BatchClaim) error {
	code, err := statusCode(status)
	if err != nil {
		return err
	}
	if b.ID == "" || !json.Valid(b.Manifest) || !json.Valid(progress) || len(b.Manifest) > 64<<20 || len(progress) > 64<<10 {
		return fmt.Errorf("invalid recovery batch")
	}
	if b.Revision == 0 {
		if len(claims) < 1 || len(claims) > 32 {
			return fmt.Errorf("batch requires bounded target claims")
		}
		args := []any{b.ID, b.Target, b.Policy, b.Digest, b.Manifest, progress}
		for _, c := range claims {
			args = append(args, c.Target, c.OperationID)
		}
		if err = stable(args...); err != nil {
			return err
		}
	} else if len(claims) != 0 {
		return fmt.Errorf("cannot alter batch claims")
	}
	next, now := b.Revision+1, time.Now().UTC()
	err = j.store.InTx(ctx, func(tx *state.Tx) error {
		if b.Revision == 0 {
			for _, c := range claims {
				if _, err := j.exec(ctx, tx, `INSERT INTO recovery_batch_claims(target,operation_id,batch_id) VALUES(?,?,?)`, c.Target, c.OperationID, b.ID); err != nil {
					return fmt.Errorf("target operation already belongs to a batch: %w", err)
				}
			}
			if _, err := j.exec(ctx, tx, `INSERT INTO recovery_batches(id,target,policy,digest,manifest,progress,status,problem,revision,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
				b.ID, b.Target, b.Policy, b.Digest, []byte(b.Manifest), []byte(progress), code, problem, next, stampNS(now)); err != nil {
				return err
			}
		} else {
			result, err := j.exec(ctx, tx, `UPDATE recovery_batches SET progress=?,status=?,problem=?,revision=?,updated_at=? WHERE id=? AND revision=?`,
				[]byte(progress), code, problem, next, stampNS(now), b.ID, b.Revision)
			if err := oneRow(result, err, "batch changed concurrently"); err != nil {
				return err
			}
		}
		_, err := j.exec(ctx, tx, `INSERT INTO recovery_batch_events(batch_id,revision,status,progress,at) VALUES(?,?,?,?,?)`, b.ID, next, code, []byte(progress), stampNS(now))
		return err
	})
	if err != nil {
		return err
	}
	b.Status, b.Problem, b.Progress, b.Revision, b.UpdatedAt = status, problem, progress, next, now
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
	var status, at string
	err := row.Scan(&b.ID, &b.Target, &b.Policy, &b.Digest, &b.Manifest, &b.Progress, &status, &b.Problem, &b.Revision, &at)
	if err != nil {
		return b, err
	}
	if b.Status, err = parseStatus(status); err != nil {
		return b, err
	}
	b.UpdatedAt, err = parseStamp(at)
	return b, err
}
