package scheduler

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"github.com/glebenator/cvkeharness/state"
)

const actionResultDomain = "scheduler.action.result/v1"

// The tool output limit is at most 1 MiB. Leave room for JSON escaping and
// the result frame, while bounding any other metadata a tool can return.
const maxActionResultBytes = 8 << 20

func actionReplayFailure() error {
	return runRefusal{CodeActionReplay, "Could not safely replay an approved action. It may have partly run. Inspect the target before retrying."}
}

// ReplayApprovedAction retrieves an authenticated result from this run.
// An action with a start marker but no verified result is unsafe to repeat.
func (b *QueueBroker) ReplayApprovedAction(ctx context.Context, key string) ([]byte, error) {
	var result []byte
	var signature, receipt, policy string
	err := b.store.db.QueryRow(ctx, `SELECT x.result,coalesce(x.result_mac,''),a.grant_mac,a.policy_hash
		FROM scheduler_actions x JOIN scheduler_approvals a ON a.grant_id=x.grant_id
		WHERE x.run_id=? AND x.action_key=?`, b.claim.RunID, key).Scan(&result, &signature, &receipt, &policy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil || len(result) == 0 || len(result) > maxActionResultBytes || policy != b.auth.Policy().Hash ||
		verify(ctx, b.auth, actionResultDomain, append(fields(b.claim.RunID, key, receipt, policy), result), signature) != nil {
		return nil, actionReplayFailure()
	}
	return result, nil
}

// BeginApprovedAction persists the start marker before invoking a tool.
func (b *QueueBroker) BeginApprovedAction(ctx context.Context, key, grant string) error {
	err := b.store.db.InTx(ctx, func(tx *state.Tx) error {
		return leaseResult(tx.Exec(ctx, `INSERT INTO scheduler_actions(run_id,action_key,grant_id)
			SELECT a.run_id,?,a.grant_id FROM scheduler_approvals a JOIN scheduler_runs r ON r.id=a.run_id
			JOIN scheduler_jobs j ON j.id=r.job_id WHERE a.run_id=? AND a.grant_id=? AND a.state='approved'
			AND r.status='running' AND j.id=? AND j.claimed_by=? AND j.lease_until>?`,
			key, b.claim.RunID, grant, b.claim.Job.ID, b.claim.owner, b.store.now().UnixNano()))
	})
	if err != nil {
		return actionReplayFailure()
	}
	return nil
}

// FinishApprovedAction seals the model-facing result, including its taint.
func (b *QueueBroker) FinishApprovedAction(ctx context.Context, key string, result []byte) error {
	if len(result) == 0 || len(result) > maxActionResultBytes {
		return actionReplayFailure()
	}
	var receipt, policy string
	err := b.store.db.InTx(ctx, func(tx *state.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT a.grant_mac,a.policy_hash FROM scheduler_actions x JOIN scheduler_approvals a
			ON a.grant_id=x.grant_id WHERE x.run_id=? AND x.action_key=?`, b.claim.RunID, key).Scan(&receipt, &policy); err != nil {
			return err
		}
		mac, err := sign(ctx, b.auth, actionResultDomain, append(fields(b.claim.RunID, key, receipt, policy), result))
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
