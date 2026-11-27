package memory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"

	"github.com/glebenator/cvkeharness/state"
)

const targetItemsDomain = "memory/target-items/v1"

// The seal detects partial rollback and deletions. A same-user process
// can roll back a whole database to an earlier consistent state, or
// restore a target's entire matching item set and seal together.
func (t TargetInspection) sealFields() [][]byte {
	return fields(t.ID, t.Environment, strconv.FormatInt(t.generation, 10), t.itemsDigest)
}

func integrityError(id string) error {
	return fmt.Errorf("memory: target %q failed its integrity check; run memory export --target %s, then memory reseal %s after review", id, id, id)
}

func itemSetDigest(items []Inspection) string {
	ordered := slices.Clone(items)
	slices.SortFunc(ordered, func(a, b Inspection) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		default:
			return 0
		}
	})
	h := sha256.New()
	for _, i := range ordered {
		fmt.Fprintf(h, "%d:%s%d:%s%d:%s", len(i.ID), i.ID, len(i.MAC), i.MAC, len(i.Status), i.Status)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Store) checkSeal(ctx context.Context, t TargetInspection, items []Inspection) (bool, error) {
	if !t.Usable || t.generation < 1 || t.itemsDigest != itemSetDigest(items) {
		return false, nil
	}
	for _, i := range items {
		if !i.MACValid || !i.Item.valid() || i.Environment != t.Environment {
			return false, nil
		}
	}
	return s.verify(ctx, targetItemsDomain, t.sealFields(), t.itemsMAC)
}

func (s *Store) targetItems(ctx context.Context, tx *state.Tx, id string) ([]Inspection, error) {
	return s.readItems(ctx, tx, "WHERE target_id=? ORDER BY id", id)
}

func (s *Store) requireSeal(ctx context.Context, tx *state.Tx, t TargetInspection) error {
	items, err := s.targetItems(ctx, tx, t.ID)
	if err != nil {
		return err
	}
	ok, err := s.checkSeal(ctx, t, items)
	if err == nil && !ok {
		err = integrityError(t.ID)
	}
	return err
}

func (s *Store) seal(ctx context.Context, tx *state.Tx, t TargetInspection) error {
	items, err := s.targetItems(ctx, tx, t.ID)
	if err != nil {
		return err
	}
	if !t.Usable {
		return errTargetStore
	}
	for _, i := range items {
		if !i.MACValid || !i.Item.valid() || i.Environment != t.Environment {
			return errItemInvalid
		}
	}
	if t.generation == math.MaxInt64 {
		return errors.New("memory: target generation exhausted")
	}
	t.generation++
	t.itemsDigest = itemSetDigest(items)
	t.itemsMAC, err = s.sign(ctx, targetItemsDomain, t.sealFields())
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE memory_targets SET generation=?, items_digest=?, items_mac=? WHERE id=?",
		t.generation, t.itemsDigest, t.itemsMAC, t.ID); err != nil {
		return err
	}
	stored, err := s.targetByID(ctx, tx, t.ID)
	if err == nil && stored != t {
		return errTargetStore
	}
	return err
}

// Reseal authenticates the reviewed set of remaining rows. confirm receives
// a snapshot outside the transaction. Invalid rows shown in that snapshot
// are discarded, and valid rows retain their original MAC and status.
// ResealDiscardReason marks the reviewed rows Reseal will discard.
const ResealDiscardReason = "invalid item; reseal will discard it"

func (s *Store) Reseal(ctx context.Context, id string, confirm func([]Inspection) (bool, error)) (bool, error) {
	var reviewed TargetInspection
	var items []Inspection
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		var err error
		reviewed, err = s.targetByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if !reviewed.Usable {
			return errTargetStore
		}
		items, err = s.targetItems(ctx, tx, id)
		return err
	})
	if err != nil {
		return false, err
	}
	if confirm == nil {
		return false, errors.New("memory: reseal requires review and confirmation")
	}
	display := slices.Clone(items)
	for n, i := range display {
		if !i.MACValid || !i.Item.valid() || i.Environment != reviewed.Environment {
			display[n].Reason = ResealDiscardReason
		}
	}
	ok, err := confirm(display)
	if err != nil || !ok {
		return false, err
	}
	err = s.db.InTx(ctx, func(tx *state.Tx) error {
		current, err := s.targetByID(ctx, tx, id)
		if err != nil {
			return err
		}
		rows, err := s.targetItems(ctx, tx, id)
		if err != nil {
			return err
		}
		if current != reviewed || !reflect.DeepEqual(items, rows) {
			return errors.New("memory: target changed during review; run memory reseal again")
		}
		for _, i := range rows {
			if i.MACValid && i.Item.valid() && i.Environment == current.Environment {
				continue
			}
			result, err := tx.Exec(ctx, "DELETE FROM memory_items WHERE target_id=? AND id=?", id, i.ID)
			if err != nil {
				return err
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				return errors.New("memory: could not discard invalid row")
			}
		}
		validSeal, err := s.verify(ctx, targetItemsDomain, current.sealFields(), current.itemsMAC)
		if err != nil {
			return err
		}
		if !validSeal {
			// An unauthenticated generation is not a reliable counter.
			// Terminal review establishes a new starting point.
			current.generation = 0
		}
		return s.seal(ctx, tx, current)
	})
	return err == nil, err
}
