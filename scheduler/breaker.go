package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/glebenator/cvkeharness/state"
)

const (
	// DefaultTokensPerRun caps the reservation for each model attempt
	// (scheduler.tokens_per_run). Input is re-sent on every request, so a
	// run of a few tool calls already spends tens of thousands.
	DefaultTokensPerRun = 100_000
	// MinModelBudget is the smallest useful model allowance.
	MinModelBudget = 256
)

// BreakerLimits apply per job within a UTC clock hour; TokensPerRun bounds
// each run. RunsPerHour counts probe-triggered runs only; TokensPerHour
// bounds every job. A zero job override inherits the global cap. A lowered
// global cap also bounds existing jobs.
type BreakerLimits struct {
	RunsPerHour   int `json:"runs_per_hour,omitempty"`
	TokensPerHour int `json:"tokens_per_hour,omitempty"`
	TokensPerRun  int `json:"tokens_per_run,omitempty"`
}

// RunCap is the per-run token cap after defaults.
func (g BreakerLimits) RunCap() int {
	if g.TokensPerRun > 0 {
		return g.TokensPerRun
	}
	return DefaultTokensPerRun
}

func (g BreakerLimits) effective(p *ProbeSpec) BreakerLimits {
	if p != nil {
		if n := p.Limits.RunsPerHour; n > 0 {
			g.RunsPerHour = min(g.RunsPerHour, n)
		}
		if n := p.Limits.TokensPerHour; n > 0 {
			g.TokensPerHour = min(g.TokensPerHour, n)
		}
	} else {
		g.RunsPerHour = 0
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
	err := db.QueryRow(ctx, `SELECT count(*),coalesce(sum(a.tokens),0) FROM scheduler_model_attempts a
		JOIN scheduler_runs r ON r.id=a.run_id WHERE r.job_id=? AND a.window=?`, id, since.Unix()).Scan(&b.LLMRuns, &b.Tokens)
	if err == nil && ((limits.RunsPerHour > 0 && b.LLMRuns >= limits.RunsPerHour) ||
		(limits.TokensPerHour > 0 && limits.TokensPerHour-b.Tokens < MinModelBudget)) {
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

// RecordProbe persists an observation under the claim's lease.
func (s *Store) RecordProbe(ctx context.Context, c Claim, result ProbeResult) error {
	return s.db.InTx(ctx, func(tx *state.Tx) error {
		now := s.now().UnixNano()
		return leaseResult(tx.Exec(ctx, `UPDATE scheduler_runs SET probe_health=?,probe_at=?,probe_exit_code=?
			WHERE id=? AND status='running' AND EXISTS(SELECT 1 FROM scheduler_jobs WHERE id=?
			AND claimed_by=? AND lease_until>?)`, result.Health, now, result.ExitCode,
			c.RunID, c.Job.ID, c.owner, now))
	})
}

// ReserveModelBudget charges an attempt before the first model request.
// An unreconciled reservation survives a crash or lease loss.
func (s *Store) ReserveModelBudget(ctx context.Context, c Claim, global BreakerLimits) (int, error) {
	var opened bool
	var at time.Time
	var budget int
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		at = s.now()
		hour := probeHour(at)
		limits := global.effective(c.Job.Probe)
		b, err := readBreaker(ctx, tx, c.Job.ID, hour, limits)
		if err != nil {
			return err
		}
		if b.OpenUntil == nil {
			budget = limits.RunCap()
			if limits.TokensPerHour > 0 {
				budget = min(budget, limits.TokensPerHour-b.Tokens)
			}
			if err := leaseResult(tx.Exec(ctx, `INSERT INTO scheduler_model_attempts(claim_owner,run_id,window,tokens)
				SELECT ?,r.id,?,? FROM scheduler_runs r JOIN scheduler_jobs j ON j.id=r.job_id
				WHERE r.id=? AND r.status='running' AND j.id=? AND j.claimed_by=? AND j.lease_until>?`,
				c.owner, hour.Unix(), budget, c.RunID, c.Job.ID, c.owner, at.UnixNano())); err != nil {
				return err
			}
			if limits.RunsPerHour > 0 && b.LLMRuns+1 >= limits.RunsPerHour {
				until := hour.Add(time.Hour)
				b.OpenUntil = &until
			}
		}
		opened, err = openBreaker(ctx, tx, c, at, b)
		return err
	})
	if err != nil {
		return 0, err
	}
	if opened {
		c.notifyBreaker(at)
	}
	if budget == 0 {
		return 0, runRefusal{CodeBreakerOpen, "LLM circuit breaker is open until " + probeHour(at).Add(time.Hour).Format(time.RFC3339)}
	}
	return budget, nil
}

func reconcileModelBudget(ctx context.Context, tx *state.Tx, c Claim, r execution) (bool, error) {
	var hour int64
	var reserved int
	err := tx.QueryRow(ctx, `SELECT window,tokens FROM scheduler_model_attempts WHERE claim_owner=? AND run_id=?`,
		c.owner, c.RunID).Scan(&hour, &reserved)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	used := max(0, r.Usage.InputTokens) + max(0, r.Usage.OutputTokens)
	if used == 0 || r.UsageUnreported {
		used = max(reserved, used)
	}
	if _, err := tx.Exec(ctx, `UPDATE scheduler_model_attempts SET tokens=? WHERE run_id=? AND claim_owner=?`, used, c.RunID, c.owner); err != nil {
		return false, err
	}
	if r.ModelLimits.TokensPerHour == 0 {
		return false, nil
	}
	at := time.Unix(hour, 0)
	b, err := readBreaker(ctx, tx, c.Job.ID, at, r.ModelLimits.effective(c.Job.Probe))
	if err != nil {
		return false, err
	}
	return openBreaker(ctx, tx, c, at, b)
}

var ErrProbeSandboxUnavailable error = runRefusal{CodeSandbox, "Probe requires the Tier A sandbox. No probe was run."}

// TokenBudgetError reports a run that spent its reserved budget, naming the
// setting that set it: the hourly cap when it left less than a full run.
func TokenBudgetError(budget int, limits BreakerLimits) error {
	setting := "scheduler.tokens_per_run"
	if budget < limits.RunCap() {
		setting = "scheduler.tokens_per_hour"
	}
	return runRefusal{CodeTokenBudget, fmt.Sprintf("Run stopped at its %d-token budget (%s). Raise it in config.yaml.", budget, setting)}
}
