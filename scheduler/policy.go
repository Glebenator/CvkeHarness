package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/state"
)

const ackDomain = "scheduler/policy-ack/v1"

var ErrPolicyAckIntegrity = errors.New("policy acknowledgment integrity check failed")

type PolicyAck struct {
	Hash string
	mac  []byte
}

type policyReader interface {
	QueryRow(context.Context, string, ...any) *state.Row
}

func readPolicyAck(ctx context.Context, db policyReader, auth authority.Authority) (PolicyAck, error) {
	var a PolicyAck
	var hash sql.NullString
	var initialized bool
	err := db.QueryRow(ctx, `SELECT a.hash,a.mac,b.id IS NOT NULL
		FROM (SELECT 1 AS id) AS singleton
		LEFT JOIN scheduler_policy_ack a USING (id)
		LEFT JOIN scheduler_policy_bootstrap b USING (id)`).Scan(&hash, &a.mac, &initialized)
	if err != nil {
		return a, err
	}
	a.Hash = hash.String
	if initialized != hash.Valid {
		return a, ErrPolicyAckIntegrity
	}
	if !initialized {
		return a, nil
	}
	ok, err := auth.VerifyRecordMAC(ctx, ackDomain, [][]byte{[]byte(a.Hash)}, a.mac)
	if err == nil && !ok {
		err = ErrPolicyAckIntegrity
	}
	return a, err
}

func (s *Store) PolicyAck(ctx context.Context, auth authority.Authority) (PolicyAck, error) {
	return readPolicyAck(ctx, s.db, auth)
}

func savePolicyAck(ctx context.Context, tx *state.Tx, auth authority.Authority) error {
	hash := auth.Policy().Hash
	mac, err := auth.RecordMAC(ctx, ackDomain, [][]byte{[]byte(hash)})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO scheduler_policy_ack(id,hash,mac) VALUES(1,?,?)
		ON CONFLICT(id) DO UPDATE SET hash=excluded.hash,mac=excluded.mac`, hash, mac)
	if err != nil {
		return err
	}
	// Track first use separately so deletion of the acknowledgment never
	// turns an existing installation into a first daemon start.
	_, err = tx.Exec(ctx, `INSERT INTO scheduler_policy_bootstrap(id) VALUES(1) ON CONFLICT DO NOTHING`)
	return err
}

// InitializePolicy establishes the first daemon policy. Existing records
// require verification and may only be replaced through AcknowledgePolicy.
func (s *Store) InitializePolicy(ctx context.Context, auth authority.Authority) (PolicyAck, error) {
	var ack PolicyAck
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		var err error
		ack, err = readPolicyAck(ctx, tx, auth)
		if err != nil || ack.Hash != "" {
			return err
		}
		if err := savePolicyAck(ctx, tx, auth); err != nil {
			return err
		}
		ack, err = readPolicyAck(ctx, tx, auth)
		return err
	})
	return ack, err
}

func (s *Store) AcknowledgePolicy(ctx context.Context, reviewed PolicyAck, auth authority.Authority) error {
	return s.db.InTx(ctx, func(tx *state.Tx) error {
		current, err := readPolicyAck(ctx, tx, auth)
		if err != nil && !errors.Is(err, ErrPolicyAckIntegrity) {
			return err
		}
		if current.Hash != reviewed.Hash || !slices.Equal(current.mac, reviewed.mac) {
			return errors.New("acknowledgment changed during review; run policy ack again")
		}
		return savePolicyAck(ctx, tx, auth)
	})
}
