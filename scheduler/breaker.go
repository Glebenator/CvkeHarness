package scheduler

import (
	"context"
	"time"

	"github.com/glebenator/cvkeharness/state"
)

// BreakerLimits apply per job within a UTC clock hour. A zero job override
// inherits the global cap. A lowered global cap also bounds existing jobs.
type BreakerLimits struct {
	RunsPerHour   int `json:"runs_per_hour,omitempty"`
	TokensPerHour int `json:"tokens_per_hour,omitempty"`
}

func (g BreakerLimits) effective(p *ProbeSpec) BreakerLimits {
	if p != nil {
		if n := p.Limits.RunsPerHour; n > 0 {
			g.RunsPerHour = min(g.RunsPerHour, n)
		}
		if n := p.Limits.TokensPerHour; n > 0 {
			g.TokensPerHour = min(g.TokensPerHour, n)
		}
	}
	return g
}

type BreakerState struct {
	Limits    BreakerLimits `json:"limits"`
	LLMRuns   int           `json:"llm_runs"`
	Tokens    int           `json:"tokens"`
	OpenUntil *time.Time    `json:"open_until,omitempty"`
}

func probeHour(now time.Time) time.Time { return now.UTC().Truncate(time.Hour) }

func readBreaker(ctx context.Context, db rowReader, id string, since time.Time, limits BreakerLimits) (BreakerState, error) {
	b := BreakerState{Limits: limits}
	err := db.QueryRow(ctx, `SELECT coalesce(sum(llm_runs),0),coalesce(sum(llm_tokens),0)
		FROM scheduler_runs WHERE job_id=? AND llm_window=?`, id, since.Unix()).Scan(&b.LLMRuns, &b.Tokens)
	if err == nil && (b.LLMRuns >= limits.RunsPerHour || b.Tokens >= limits.TokensPerHour) {
		until := since.Add(time.Hour)
		b.OpenUntil = &until
	}
	return b, err
}

// ProbeBreaker reads durable counters for the job's current UTC hour.
func (s *Store) ProbeBreaker(ctx context.Context, job Job, global BreakerLimits) (BreakerState, error) {
	return readBreaker(ctx, s.db, job.ID, probeHour(s.now()), global.effective(job.Probe))
}

func openBreaker(ctx context.Context, tx *state.Tx, c Claim, now time.Time, b BreakerState) (bool, error) {
	if b.OpenUntil == nil {
		return false, nil
	}
	hour := probeHour(now).Unix()
	r, err := tx.Exec(ctx, `UPDATE scheduler_runs SET breaker_notified_window=? WHERE id=?
		AND NOT EXISTS(SELECT 1 FROM scheduler_runs WHERE job_id=? AND breaker_notified_window=?)`,
		hour, c.RunID, c.Job.ID, hour)
	if err != nil {
		return false, err
	}
	rows, err := r.RowsAffected()
	return rows == 1, err
}

func (c Claim) notifyBreaker(now time.Time) {
	if c.notify != nil {
		c.notify(Notification{jobID: c.Job.ID, status: notificationBreakerOpen, reason: CodeBreakerOpen, at: now})
	}
}

// RecordProbe records the observed result and reserves an LLM attempt for
// drift under the live lease. A durable reservation survives worker crashes.
func (s *Store) RecordProbe(ctx context.Context, c Claim, result ProbeResult, global BreakerLimits) error {
	var blocked, opened bool
	var at time.Time
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		at = s.now()
		if err := leaseResult(tx.Exec(ctx, `UPDATE scheduler_runs SET probe_health=?,probe_at=?,probe_exit_code=?
			WHERE id=? AND status='running' AND EXISTS(SELECT 1 FROM scheduler_jobs WHERE id=?
			AND claimed_by=? AND lease_until>?)`, result.Health, at.UnixNano(), result.ExitCode,
			c.RunID, c.Job.ID, c.owner, at.UnixNano())); err != nil {
			return err
		}
		if result.Health == ProbeHealthy {
			return nil
		}
		hour := probeHour(at)
		limits := global.effective(c.Job.Probe)
		b, err := readBreaker(ctx, tx, c.Job.ID, hour, limits)
		if err != nil {
			return err
		}
		blocked = b.OpenUntil != nil
		if !blocked {
			h := hour.Unix()
			if err := one(tx.Exec(ctx, `UPDATE scheduler_runs SET llm_runs=CASE WHEN llm_window=? THEN llm_runs+1 ELSE 1 END,
				llm_tokens=CASE WHEN llm_window=? THEN llm_tokens ELSE 0 END,llm_window=? WHERE id=?`,
				h, h, h, c.RunID)); err != nil {
				return err
			}
			b, err = readBreaker(ctx, tx, c.Job.ID, hour, limits)
			if err != nil {
				return err
			}
		}
		opened, err = openBreaker(ctx, tx, c, at, b)
		return err
	})
	if err != nil {
		return err
	}
	if opened {
		c.notifyBreaker(at)
	}
	if blocked {
		return runRefusal{CodeBreakerOpen, "probe drift; LLM circuit breaker is open until " + probeHour(at).Add(time.Hour).Format(time.RFC3339)}
	}
	return nil
}
