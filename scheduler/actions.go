// Journals approved action executions and returns recorded outcomes to resumed runs.

package scheduler

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strconv"

	"github.com/glebenator/cvkeharness/state"
)

const actionResultDomain = "scheduler.action.result/v2"

const maxActionResultBytes = 8 << 20

func actionReplayFailure() error {
	return runRefusal{CodeActionReplay, "Could not safely replay an approved action. It may have partly run. Inspect the target before retrying."}
}

func actionResultFields(run string, seq int, key, receipt, policy string, result []byte) [][]byte {
	return append(fields(run, strconv.Itoa(seq), key, receipt, policy), result)
}

func (b *QueueBroker) ReplayDiverged() error { return actionReplayFailure() }

func (b *QueueBroker) JournaledAction(ctx context.Context, seq int) (string, []byte, error) {
	var key, signature, receipt, policy string
	var result []byte
	err := b.store.db.QueryRow(ctx, `SELECT x.action_key,x.result,coalesce(x.result_mac,''),coalesce(a.grant_mac,''),x.policy_hash
		FROM scheduler_actions x LEFT JOIN scheduler_approvals a ON a.grant_id=x.grant_id
		WHERE x.run_id=? AND x.seq=? AND (x.grant_id IS NULL OR (a.run_id=x.run_id AND a.state='approved' AND a.policy_hash=x.policy_hash))`,
		b.claim.RunID, seq).Scan(&key, &result, &signature, &receipt, &policy)
	if errors.Is(err, sql.ErrNoRows) {
		var exists bool
		if err := b.store.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scheduler_actions WHERE run_id=? AND seq>=?)`,
			b.claim.RunID, seq).Scan(&exists); err != nil || exists {
			return "", nil, actionReplayFailure()
		}
		return "", nil, nil
	}
	switch {
	case err != nil || key == "":
		return "", nil, actionReplayFailure()
	case len(result) == 0 && signature == "":
		return key, nil, nil
	case len(result) == 0 || len(result) > maxActionResultBytes || policy != b.auth.Policy().Hash ||
		verify(ctx, b.auth, actionResultDomain, actionResultFields(b.claim.RunID, seq, key, receipt, policy, result), signature) != nil:
		return "", nil, actionReplayFailure()
	}
	return key, result, nil
}

func (b *QueueBroker) BeginApprovedAction(ctx context.Context, seq int, key, grant string) error {
	now := b.store.now().UnixNano()
	err := b.store.db.InTx(ctx, func(tx *state.Tx) error {
		if grant == "" {
			return leaseResult(tx.Exec(ctx, `INSERT INTO scheduler_actions(run_id,seq,action_key,grant_id,policy_hash)
				SELECT r.id,?,?,NULL,? FROM scheduler_runs r JOIN scheduler_jobs j ON j.id=r.job_id
				WHERE r.id=? AND r.status='running' AND j.id=? AND j.claimed_by=? AND j.lease_until>?
				AND (SELECT count(*) FROM scheduler_actions WHERE run_id=r.id)=?`,
				seq, key, b.auth.Policy().Hash, b.claim.RunID, b.claim.Job.ID, b.claim.owner, now, seq))
		}
		return leaseResult(tx.Exec(ctx, `INSERT INTO scheduler_actions(run_id,seq,action_key,grant_id,policy_hash)
			SELECT a.run_id,?,?,a.grant_id,a.policy_hash FROM scheduler_approvals a JOIN scheduler_runs r ON r.id=a.run_id
			JOIN scheduler_jobs j ON j.id=r.job_id WHERE a.run_id=? AND a.grant_id=? AND a.state='approved'
			AND r.status='running' AND j.id=? AND j.claimed_by=? AND j.lease_until>?
			AND (SELECT count(*) FROM scheduler_actions WHERE run_id=a.run_id)=?`,
			seq, key, b.claim.RunID, grant, b.claim.Job.ID, b.claim.owner, now, seq))
	})
	if err != nil {
		return actionReplayFailure()
	}
	return nil
}

func (b *QueueBroker) FinishApprovedAction(ctx context.Context, key string, result []byte) error {
	if len(result) == 0 || len(result) > maxActionResultBytes {
		return actionReplayFailure()
	}
	err := b.store.db.InTx(ctx, func(tx *state.Tx) error {
		var seq int
		var receipt, policy string
		if err := tx.QueryRow(ctx, `SELECT x.seq,coalesce(a.grant_mac,''),x.policy_hash FROM scheduler_actions x
			LEFT JOIN scheduler_approvals a ON a.grant_id=x.grant_id WHERE x.run_id=? AND x.action_key=?`,
			b.claim.RunID, key).Scan(&seq, &receipt, &policy); err != nil {
			return err
		}
		mac, err := sign(ctx, b.auth, actionResultDomain, actionResultFields(b.claim.RunID, seq, key, receipt, policy, result))
		if err != nil {
			return err
		}
		if err := leaseResult(tx.Exec(ctx, `UPDATE scheduler_actions SET result=?,result_mac=?
			WHERE run_id=? AND action_key=? AND result IS NULL AND EXISTS(
				SELECT 1 FROM scheduler_jobs WHERE id=? AND claimed_by=? AND lease_until>?)`,
			result, mac, b.claim.RunID, key, b.claim.Job.ID, b.claim.owner, b.store.now().UnixNano())); err != nil {
			return err
		}
		var saved []byte
		var savedMAC string
		if err := tx.QueryRow(ctx, `SELECT result,result_mac FROM scheduler_actions WHERE run_id=? AND action_key=?`,
			b.claim.RunID, key).Scan(&saved, &savedMAC); err != nil {
			return err
		}
		if !bytes.Equal(saved, result) || savedMAC != mac {
			return actionReplayFailure()
		}
		return nil
	})
	if err != nil {
		return actionReplayFailure()
	}
	return nil
}
