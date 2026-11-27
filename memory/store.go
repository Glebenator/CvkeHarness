package memory

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/state"
)

var migration = state.Migration{Domain: "memory", Steps: []state.Step{state.SQL(
	`CREATE TABLE memory_targets (
		id TEXT PRIMARY KEY NOT NULL,
		environment TEXT NOT NULL,
		label TEXT NOT NULL,
		mac TEXT NOT NULL,
		generation INTEGER NOT NULL DEFAULT 0 CHECK(generation >= 0),
		items_digest TEXT NOT NULL DEFAULT '',
		items_mac TEXT NOT NULL DEFAULT ''
	) STRICT`,
	`CREATE TABLE memory_items (
		id TEXT PRIMARY KEY NOT NULL,
		target_id TEXT NOT NULL REFERENCES memory_targets(id),
		environment TEXT NOT NULL,
		kind TEXT NOT NULL,
		body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) <= 4096),
		source TEXT NOT NULL,
		session_id TEXT NOT NULL,
		taint TEXT NOT NULL,
		status TEXT NOT NULL,
		trust TEXT NOT NULL,
		created_at INTEGER NOT NULL CHECK(created_at BETWEEN 1 AND 253402300799999),
		updated_at INTEGER NOT NULL CHECK(updated_at BETWEEN 1 AND 253402300799999),
		expires_at INTEGER NOT NULL CHECK(expires_at BETWEEN 0 AND 253402300799999),
		digest TEXT NOT NULL,
		mac TEXT NOT NULL,
		UNIQUE(target_id, digest)
	) STRICT`,
)}}

const (
	targetDomain = "memory/target/v1"
	itemDomain   = "memory/item/v1"
	itemFields   = "id, target_id, environment, kind, body, source, session_id, taint, status, trust, created_at, updated_at, expires_at, digest"
)

var (
	errItemMissing = errors.New("memory: item not found; run memory list --all")
	errItemInvalid = errors.New("memory: item failed verification; run memory inspect")
	errTargetStore = errors.New("memory: target metadata failed verification; run memory targets")
)

// Store uses a caller-owned state database and authority.
type Store struct {
	db   *state.Store
	auth authority.Authority
	now  func() time.Time
}

type Options struct {
	// Now defaults to time.Now and must be safe to call concurrently.
	Now func() time.Time
}

func New(ctx context.Context, db *state.Store, auth authority.Authority, opts Options) (*Store, error) {
	if db == nil || auth == nil {
		return nil, errors.New("memory: state and authority are required")
	}
	if err := db.Migrate(ctx, migration); err != nil {
		return nil, err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Store{db: db, auth: auth, now: opts.Now}, nil
}

func (s *Store) sign(ctx context.Context, domain string, fields [][]byte) (string, error) {
	mac, err := s.auth.RecordMAC(ctx, domain, fields)
	return hex.EncodeToString(mac), err
}

func (s *Store) verify(ctx context.Context, domain string, fields [][]byte, mac string) (bool, error) {
	raw, err := hex.DecodeString(mac)
	if err != nil || hex.EncodeToString(raw) != mac {
		return false, nil
	}
	return s.auth.VerifyRecordMAC(ctx, domain, fields, raw)
}

func fields(values ...string) [][]byte {
	out := make([][]byte, len(values))
	for i, value := range values {
		out[i] = []byte(value)
	}
	return out
}

func millis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func clockTime(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func (i Item) fields() [][]byte {
	return fields(i.ID, i.TargetID, i.Environment, string(i.Kind), i.Body,
		string(i.Provenance.Source), i.Provenance.SessionID, i.Provenance.Taint,
		string(i.Status), string(i.Trust), strconv.FormatInt(millis(i.CreatedAt), 10),
		strconv.FormatInt(millis(i.UpdatedAt), 10), strconv.FormatInt(millis(i.ExpiresAt), 10), i.Digest)
}

type scanner interface{ Scan(...any) error }

func (s *Store) loadItem(ctx context.Context, row scanner) (Inspection, error) {
	var i Inspection
	var created, updated, expires int64
	err := row.Scan(&i.ID, &i.TargetID, &i.Environment, &i.Kind, &i.Body,
		&i.Provenance.Source, &i.Provenance.SessionID, &i.Provenance.Taint,
		&i.Status, &i.Trust, &created, &updated, &expires, &i.Digest, &i.MAC)
	if err != nil {
		return i, err
	}
	i.CreatedAt, i.UpdatedAt, i.ExpiresAt = clockTime(created), clockTime(updated), clockTime(expires)
	i.MACValid, err = s.verify(ctx, itemDomain, i.Item.fields(), i.MAC)
	return i, err
}

// The readback catches any write-path masking changes before the transaction
// commits, including a new secret literal registered between masking and Exec.
func (s *Store) saveItem(ctx context.Context, tx *state.Tx, i Item) (Inspection, error) {
	mac, err := s.sign(ctx, itemDomain, i.fields())
	if err != nil {
		return Inspection{}, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO memory_items (`+itemFields+`, mac)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET body=excluded.body, source=excluded.source,
		session_id=excluded.session_id, taint=excluded.taint, status=excluded.status,
		trust=excluded.trust, updated_at=excluded.updated_at, expires_at=excluded.expires_at, mac=excluded.mac`,
		i.ID, i.TargetID, i.Environment, string(i.Kind), i.Body,
		string(i.Provenance.Source), i.Provenance.SessionID, i.Provenance.Taint,
		string(i.Status), string(i.Trust), millis(i.CreatedAt), millis(i.UpdatedAt), millis(i.ExpiresAt), i.Digest, mac)
	if err != nil {
		return Inspection{}, err
	}
	stored, err := s.itemByID(ctx, tx, i.ID)
	if errors.Is(err, errItemMissing) || (err == nil && (!stored.MACValid || stored.MAC != mac)) {
		return Inspection{}, errors.New("memory: write was altered by state masking; use different identifiers or text")
	}
	return stored, err
}

func (s *Store) itemByID(ctx context.Context, tx *state.Tx, id string) (Inspection, error) {
	i, err := s.loadItem(ctx, tx.QueryRow(ctx, `SELECT `+itemFields+`, mac FROM memory_items WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		err = errItemMissing
	}
	return i, err
}

const targetColumns = "id, environment, label, mac, generation, items_digest, items_mac"

func (s *Store) loadTarget(ctx context.Context, row scanner) (TargetInspection, error) {
	var t TargetInspection
	var mac string
	if err := row.Scan(&t.ID, &t.Environment, &t.Label, &mac, &t.generation, &t.itemsDigest, &t.itemsMAC); err != nil {
		return t, err
	}
	ok, err := s.verify(ctx, targetDomain, fields(t.ID, t.Environment, t.Label), mac)
	t.MACValid, t.Usable = ok, ok && t.Target.valid()
	return t, err
}

func (s *Store) targetByID(ctx context.Context, tx *state.Tx, id string) (TargetInspection, error) {
	t, err := s.loadTarget(ctx, tx.QueryRow(ctx, `SELECT `+targetColumns+` FROM memory_targets WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return t, err
}

type queryer interface {
	Query(context.Context, string, ...any) (*sql.Rows, error)
}

func (s *Store) targets(ctx context.Context, q queryer) ([]TargetInspection, error) {
	rows, err := q.Query(ctx, `SELECT `+targetColumns+` FROM memory_targets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	targets := []TargetInspection{}
	for rows.Next() {
		t, err := s.loadTarget(ctx, rows)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	return targets, rows.Err()
}

// Targets lists enrolled targets with their record and item-set integrity.
func (s *Store) Targets(ctx context.Context) ([]TargetInspection, error) {
	var out []TargetInspection
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		var err error
		if out, err = s.targets(ctx, tx); err != nil {
			return err
		}
		for n := range out {
			items, err := s.targetItems(ctx, tx, out[n].ID)
			if err != nil {
				return err
			}
			if out[n].Sealed, err = s.checkSeal(ctx, out[n], items); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

func (s *Store) AddTarget(ctx context.Context, t Target) error {
	if !t.valid() {
		return errors.New("memory: provide a stable ID, lowercase environment and single-line label")
	}
	if secrets.Mask(t.ID) != t.ID || secrets.Mask(t.Environment) != t.Environment || secrets.Mask(t.Label) != t.Label {
		return errors.New("memory: target fields match a secret; use different identifiers or label")
	}
	return s.db.InTx(ctx, func(tx *state.Tx) error {
		existing, err := s.targetByID(ctx, tx, t.ID)
		switch {
		case err != nil:
			return err
		case existing.Usable && existing.Target == t:
			return nil
		case existing.ID != "":
			return errors.New("memory: target ID already exists; choose a new ID")
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM memory_targets`).Scan(&count); err != nil {
			return err
		}
		if count >= MaxTargets {
			return fmt.Errorf("memory: target cap (%d) reached", MaxTargets)
		}
		if err := s.insertTarget(ctx, tx, t); err != nil {
			return err
		}
		stored, err := s.targetByID(ctx, tx, t.ID)
		if err == nil && (!stored.Usable || stored.Target != t) {
			return errTargetStore
		}
		if err != nil {
			return err
		}
		return s.seal(ctx, tx, stored)
	})
}

func (s *Store) insertTarget(ctx context.Context, tx *state.Tx, t Target) error {
	mac, err := s.sign(ctx, targetDomain, fields(t.ID, t.Environment, t.Label))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO memory_targets (id, environment, label, mac) VALUES (?, ?, ?, ?)`,
		t.ID, t.Environment, t.Label, mac)
	return err
}

// resolveTarget returns a reason for an unresolved or unsafe target and
// reserves errors for storage/authority failures.
func (s *Store) resolveTarget(ctx context.Context, tx *state.Tx, ref TargetRef) (TargetInspection, string, error) {
	if !validEnvironment(ref.Environment) {
		return TargetInspection{}, "session target requires an explicit environment", nil
	}
	if ref.ID != "" {
		t, err := s.targetByID(ctx, tx, ref.ID)
		switch {
		case err != nil:
			return t, "", err
		case t.ID == "":
			return t, "unknown session target", nil
		case !t.Usable:
			return t, "target metadata failed verification", nil
		case t.Environment != ref.Environment || (ref.Label != "" && ref.Label != t.Label):
			return t, "session target metadata conflicts with its enrolled identity", nil
		default:
			return t, "", nil
		}
	}
	if !validLine(ref.Label, 128) {
		return TargetInspection{}, "session target requires an ID or exact label", nil
	}
	targets, err := s.targets(ctx, tx)
	if err != nil {
		return TargetInspection{}, "", err
	}
	var match TargetInspection
	for _, t := range targets {
		// An edited label or environment must never turn ambiguity into
		// an apparent unique match.
		if !t.Usable {
			return TargetInspection{}, "target directory failed verification; use a pinned ID", nil
		}
		if t.Label == ref.Label && t.Environment == ref.Environment {
			if match.ID != "" {
				return TargetInspection{}, "ambiguous session target label; use a pinned ID", nil
			}
			match = t
		}
	}
	if match.ID == "" {
		return match, "unknown session target in this environment", nil
	}
	return match, "", nil
}
