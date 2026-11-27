package memory

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/targetid"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/state"
)

func digest(t Target, k Kind, body string) string {
	normalized := strings.Join(strings.Fields(body), " ")
	sum := sha256.Sum256([]byte(t.ID + "\x00" + string(k) + "\x00" + normalized))
	return hex.EncodeToString(sum[:])
}

func (s *Store) Remember(ctx context.Context, req WriteRequest) (WriteResult, error) {
	if !req.Kind.Valid() {
		return WriteResult{}, errors.New("memory: kind must be fact, playbook, finding or caution")
	}
	if err := ValidateText(req.Text); err != nil {
		return WriteResult{}, err
	}
	body, masked := sanitizeBody(req.Text)
	out := WriteResult{Masked: masked}
	if err := ValidateText(body); err != nil {
		return out, err
	}
	p := req.Provenance
	switch p.Source {
	case Operator:
		if p.SessionID != "" || p.Taint != "" || req.Demote {
			return out, errors.New("memory: operator writes cannot carry agent provenance")
		}
	case Agent:
		if !targetid.ValidID(p.SessionID) || secrets.Mask(p.SessionID) != p.SessionID {
			return out, errors.New("memory: provide a safe session ID for an agent write")
		}
		if req.Demote || p.Taint != "" {
			safe := strings.TrimSpace(termui.SanitizeLine(p.Taint))
			label := secrets.Mask(safe)
			out.Masked = out.Masked || label != safe
			if !validLine(label, 256) {
				label = "tainted_session"
			}
			p.Taint = label
		}
	default:
		return out, errors.New("memory: invalid write provenance")
	}
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		t, reason, err := s.resolveTarget(ctx, tx, req.Target)
		if err != nil {
			return err
		}
		if reason != "" {
			return fmt.Errorf("memory: %s; run memory targets", reason)
		}
		if err := s.requireSeal(ctx, tx, t); err != nil {
			return err
		}
		now := s.now().UTC().Truncate(time.Millisecond)
		key := digest(t.Target, req.Kind, body)
		existing, err := s.loadItem(ctx, tx.QueryRow(ctx, `SELECT `+itemFields+`, mac FROM memory_items
			WHERE target_id = ? AND digest = ?`, t.ID, key))
		i := Item{TargetID: t.ID, Environment: t.Environment, Kind: req.Kind, Body: body,
			Provenance: p, Status: Active, Trust: Verified, Digest: key, CreatedAt: now, UpdatedAt: now}
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if err := s.makeRoom(ctx, tx, t.ID, now); err != nil {
				return err
			}
			var id [16]byte
			rand.Read(id[:])
			i.ID = hex.EncodeToString(id[:])
		case err != nil:
			return err
		case !existing.MACValid || !existing.Item.valid() || existing.Environment != t.Environment:
			return errItemInvalid
		default:
			// A repeat cannot erase an operator decision or launder tainted
			// input by submitting the same text from a clean session.
			if p.Source == Agent && (existing.Trust == Verified || existing.Status == Retired ||
				(existing.Trust == Untrusted && p.Taint == "")) {
				out.Inspection, err = s.assess(ctx, existing, t, now)
				return err
			}
			i.ID, i.CreatedAt = existing.ID, existing.CreatedAt
		}
		if p.Source == Agent {
			i.ExpiresAt = now.Add(req.Kind.ttl())
			i.Status, i.Trust = Candidate, Unverified
			switch {
			case p.Taint != "":
				i.Trust = Untrusted
			case req.Kind == Fact || req.Kind == Finding:
				i.Status = Active
			}
		}
		if !i.valid() {
			return errors.New("memory: write time precedes the existing record")
		}
		stored, err := s.saveItem(ctx, tx, i)
		if err != nil {
			return err
		}
		t, err = s.targetByID(ctx, tx, t.ID)
		if err != nil {
			return err
		}
		if err := s.seal(ctx, tx, t); err != nil {
			return err
		}
		out.Inspection, err = s.assess(ctx, stored, t, now)
		out.Changed = err == nil
		return err
	})
	if err != nil {
		return WriteResult{Masked: out.Masked}, err
	}
	return out, nil
}

func (i Item) valid() bool {
	if !itemID.MatchString(i.ID) || !i.Kind.Valid() || !i.enumsValid() || ValidateText(i.Body) != nil ||
		i.CreatedAt.IsZero() || i.UpdatedAt.Before(i.CreatedAt) {
		return false
	}
	switch i.Provenance.Source {
	case Operator:
		return i.Provenance.SessionID == "" && i.Provenance.Taint == "" && i.Trust == Verified
	case Agent:
		return targetid.ValidID(i.Provenance.SessionID) && !i.ExpiresAt.IsZero() && i.ExpiresAt.After(i.CreatedAt) &&
			(i.Provenance.Taint == "" || validLine(i.Provenance.Taint, 256))
	default:
		return false
	}
}

func (s *Store) Confirm(ctx context.Context, id string) (Inspection, error) {
	return s.transition(ctx, id, Active)
}

func (s *Store) Retire(ctx context.Context, id string) (Inspection, error) {
	return s.transition(ctx, id, Retired)
}

func (s *Store) transition(ctx context.Context, id string, status Status) (Inspection, error) {
	var out Inspection
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		i, err := s.itemByID(ctx, tx, id)
		if err != nil {
			return err
		}
		t, err := s.targetByID(ctx, tx, i.TargetID)
		if err != nil {
			return err
		}
		now := s.now().UTC().Truncate(time.Millisecond)
		if !i.MACValid || !i.Item.valid() {
			return errItemInvalid
		}
		if !t.Usable || t.Environment != i.Environment {
			return errTargetStore
		}
		if err := s.requireSeal(ctx, tx, t); err != nil {
			return err
		}
		if now.Before(i.UpdatedAt) {
			return errors.New("memory: item timestamp is in the future")
		}
		if status == Active {
			if i.Status == Retired || i.expired(now) {
				return errors.New("memory: item expired or retired; use memory add to write a current entry")
			}
			i.Trust = Verified
		}
		i.Status, i.UpdatedAt = status, now
		i, err = s.saveItem(ctx, tx, i.Item)
		if err != nil {
			return err
		}
		if err := s.seal(ctx, tx, t); err != nil {
			return err
		}
		out, err = s.assess(ctx, i, t, now)
		return err
	})
	return out, err
}

func (i Item) expired(now time.Time) bool {
	return !i.ExpiresAt.IsZero() && !now.Before(i.ExpiresAt)
}

func (i Item) enumsValid() bool {
	return (i.Status == Candidate || i.Status == Active || i.Status == Retired) &&
		(i.Trust == Untrusted || i.Trust == Unverified || i.Trust == Verified)
}

func (s *Store) makeRoom(ctx context.Context, tx *state.Tx, targetID string, now time.Time) error {
	var perTarget, total int
	if err := tx.QueryRow(ctx, `SELECT count(CASE WHEN target_id = ? THEN 1 END), count(*) FROM memory_items`,
		targetID).Scan(&perTarget, &total); err != nil {
		return err
	}
	if need := perTarget - MaxItemsPerTarget + 1; need > 0 {
		n, err := s.prune(ctx, tx, targetID, now, need)
		if err != nil {
			return err
		}
		if n < need {
			return fmt.Errorf("memory: target cap (%d) reached; retire an item or run memory prune", MaxItemsPerTarget)
		}
		total -= n
	}
	if need := total - MaxItems + 1; need > 0 {
		n, err := s.prune(ctx, tx, "", now, need)
		if err != nil {
			return err
		}
		if n < need {
			return fmt.Errorf("memory: total cap (%d) reached; retire an item or run memory prune", MaxItems)
		}
	}
	return nil
}

func (s *Store) Prune(ctx context.Context) (int, error) {
	var count int
	err := s.db.InTx(ctx, func(tx *state.Tx) (err error) {
		count, err = s.prune(ctx, tx, "", s.now(), MaxItems)
		return err
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) prune(ctx context.Context, tx *state.Tx, targetID string, now time.Time, limit int) (int, error) {
	rows, err := s.readItems(ctx, tx, `WHERE (? = '' OR target_id = ?)
		AND (status = ? OR (expires_at != 0 AND expires_at <= ?)) ORDER BY updated_at, id`,
		targetID, targetID, string(Retired), millis(now))
	if err != nil {
		return 0, err
	}
	var count int
	affected := map[string]TargetInspection{}
	for _, i := range rows {
		if !i.MACValid || !i.Item.valid() {
			continue
		}
		if _, ok := affected[i.TargetID]; !ok {
			t, err := s.targetByID(ctx, tx, i.TargetID)
			if err != nil {
				return 0, err
			}
			if err := s.requireSeal(ctx, tx, t); err != nil {
				return 0, err
			}
			affected[i.TargetID] = t
		}
		res, err := tx.Exec(ctx, `DELETE FROM memory_items WHERE id = ? AND mac = ?`, i.ID, i.MAC)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		if n != 1 {
			return 0, errors.New("memory: prune identifier was altered by state masking")
		}
		count++
		if count == limit {
			break
		}
	}
	for _, t := range affected {
		if err := s.seal(ctx, tx, t); err != nil {
			return 0, err
		}
	}
	return count, nil
}
