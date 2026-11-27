package scheduler

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/state"
)

type Claim struct {
	Job          Job
	RunID        string
	owner        string
	notify       func(Notification)
	pinAuthority authority.Authority
}

func (s *Store) claim(ctx context.Context, owner string, lease time.Duration) (*Claim, error) {
	return s.claimWithEvents(ctx, owner, lease, nil)
}

func (s *Store) claimWithEvents(ctx context.Context, owner string, lease time.Duration, notify func(Notification)) (*Claim, error) {
	var claim *Claim
	var event Notification
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		now := s.now()
		if err := expireApprovals(ctx, tx, now.UnixNano()); err != nil {
			return err
		}
		var id, runID, status string
		err := tx.QueryRow(ctx, `SELECT j.id,coalesce(r.id,''),coalesce(r.status,'')
			FROM scheduler_jobs j LEFT JOIN scheduler_runs r ON r.job_id=j.id
			AND r.status IN ('queued','running','waiting_approval')
			WHERE (j.lease_until<=? AND r.status='running') OR (j.enabled=1 AND j.pause_reason IS NULL AND j.claimed_by IS NULL
				AND (r.status='queued' OR (r.id IS NULL AND j.next_run_at<=?)))
			ORDER BY CASE WHEN r.status IS NULL THEN j.next_run_at ELSE r.queued_at END,j.id LIMIT 1`,
			now.UnixNano(), now.UnixNano()).Scan(&id, &runID, &status)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		job, err := scanJob(tx.QueryRow(ctx, `SELECT `+jobColumns+` FROM scheduler_jobs WHERE id=?`, id))
		if err != nil {
			return err
		}
		if status == string(Running) {
			if err := retireClaim(ctx, tx, job, runID, now); err != nil {
				return err
			}
			return nil
		}
		if !job.Enabled {
			return nil
		}
		next, scheduleErr := nextRun(job.Schedule, now)
		due := status == ""
		if runID == "" {
			runID = rand.Text()
			if err := insertRun(ctx, tx, id, runID, now); err != nil {
				return err
			}
		}
		if scheduleErr != nil {
			summary := "Invalid schedule. Update the job before resuming it."
			code := CodeExecution
			var refusal any
			if job.PromptDigest != nil || len(job.pinMAC) != 0 {
				summary, code, refusal = string(PinsIntegrityFailed), CodeNone, CodePinIntegrity
			}
			reason := code
			if refusal != nil {
				reason = CodePinIntegrity
			}
			if _, err := tx.Exec(ctx, `UPDATE scheduler_jobs SET
				enabled=0,pin_mac=NULL,pause_reason=?,updated_at=? WHERE id=?`, refusal, now.UnixNano(), id); err != nil {
				return err
			}
			event = Notification{jobID: id, status: Failed, reason: reason, at: now}
			return one(tx.Exec(ctx, `UPDATE scheduler_runs SET status='failed',ended_at=?,error_code=?,refusal_code=?,summary=?
				WHERE id=?`, now.UnixNano(), code, refusal, summary, runID))
		}
		var nextAt any
		if strings.HasPrefix(job.Schedule, "every ") {
			nextAt = next.UnixNano()
		}
		if err := one(tx.Exec(ctx, `UPDATE scheduler_jobs SET claimed_by=?,lease_until=?,heartbeat_at=?,
			next_run_at=CASE WHEN ? THEN ? ELSE next_run_at END WHERE id=? AND claimed_by IS NULL`,
			owner, now.Add(lease).UnixNano(), now.UnixNano(), due, nextAt, id)); err != nil {
			return err
		}
		if err := one(tx.Exec(ctx, `UPDATE scheduler_runs SET status='running',started_at=?,
			ended_at=NULL,summary='',error_code='',refusal_code=NULL,breaker_skipped=0 WHERE id=? AND status='queued'`, now.UnixNano(), runID)); err != nil {
			return err
		}
		claim = &Claim{Job: job, RunID: runID, owner: owner, notify: notify}
		return nil
	})
	if err == nil && notify != nil && event.status != "" {
		notify(event)
	}
	return claim, err
}

func retireClaim(ctx context.Context, tx *state.Tx, job Job, runID string, now time.Time) error {
	var next any
	summary := `Lost: the worker stopped mid-run and may have partly acted. Inspect the target, then run "cvkeharness jobs run-now ` + job.ID + `".`
	if !strings.HasPrefix(job.Schedule, "at ") && job.NextRunAt != nil {
		at := *job.NextRunAt
		if !at.After(now) {
			if subsequent, err := nextRun(job.Schedule, now); err == nil {
				interval := subsequent.Sub(now)
				at = now.Add(interval - now.Sub(at)%interval)
			}
		}
		next = at.UnixNano()
	}
	if err := one(tx.Exec(ctx, `UPDATE scheduler_jobs SET claimed_by=NULL,lease_until=NULL,heartbeat_at=NULL,next_run_at=?
		WHERE id=? AND lease_until<=?`, next, job.ID, now.UnixNano())); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE scheduler_approvals SET state='invalid'
		WHERE run_id=? AND state IN ('pending','approved')`, runID); err != nil {
		return err
	}
	return one(tx.Exec(ctx, `UPDATE scheduler_runs SET status='lost',error_code='lease_lost',ended_at=?,summary=?
		WHERE id=? AND status='running'`, now.UnixNano(), summary, runID))
}

func leaseResult(result sql.Result, err error) error {
	err = one(result, err)
	if errors.Is(err, ErrNotFound) {
		return ErrLeaseLost
	}
	return err
}

func (s *Store) renew(ctx context.Context, c Claim, lease time.Duration) error {
	return s.db.InTx(ctx, func(tx *state.Tx) error {
		// Sample after taking the writer lock. A renewal stalled behind
		// another writer cannot revive a lease that expired while waiting.
		now := s.now()
		return leaseResult(tx.Exec(ctx, `UPDATE scheduler_jobs SET lease_until=?,heartbeat_at=?
			WHERE id=? AND claimed_by=? AND lease_until>?`, now.Add(lease).UnixNano(), now.UnixNano(),
			c.Job.ID, c.owner, now.UnixNano()))
	})
}

// Result contains bounded-history inputs from a runner.
type Result struct {
	Summary string
	// Refusals counts the attempt's refused, denied or rejected calls. A
	// run keeps the largest count of its attempts: a replay after an
	// approval repeats the same calls.
	Refusals        int
	Usage           Usage
	ModelLimits     BreakerLimits
	UsageUnreported bool
}

// Runner executes one prompt and must stop when ctx is cancelled.
type Runner func(ctx context.Context, claim Claim) (Result, error)

type WorkerOptions struct {
	Slots                                             int
	Lease, Heartbeat, Poll, RunTimeout, ShutdownGrace time.Duration
	OnError                                           func(error)                 // Called concurrently by slots, if configured.
	BeforeClaim                                       func(context.Context) error // Serialized with claims. An error stops all slots.
	Notify                                            func(Notification)          // Called after commit; may be called concurrently by slots.
	// PinAuthority re-signs authentic definitions when an automatic pause
	// changes their enabled flag. With no authority the pause invalidates the
	// pins, so those jobs require a new review before they can resume.
	PinAuthority authority.Authority
}

type execution struct {
	Result
	status RunStatus
	code   ErrorCode
}

func (s *Store) complete(ctx context.Context, c Claim, r execution) error {
	var event Notification
	var opened bool
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		now := s.now().UnixNano()
		if err := leaseResult(tx.Exec(ctx, `UPDATE scheduler_jobs SET claimed_by=NULL,lease_until=NULL,heartbeat_at=NULL
			WHERE id=? AND claimed_by=? AND lease_until>?`, c.Job.ID, c.owner, now)); err != nil {
			return err
		}
		// The broker stages its request while the lease is live. Only a
		// completed, waiting run exposes that request for operator review.
		var pending sql.NullString
		err := tx.QueryRow(ctx, `SELECT id FROM scheduler_approvals WHERE run_id=? AND state='pending'`, c.RunID).Scan(&pending)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		// A Runner may return the agent's deferred error directly.
		// The staged card is authoritative for generic execution errors.
		canWait := r.code == CodeNone || r.code == CodeApproval || r.code == CodeExecution
		if pending.Valid && canWait && (r.status == Succeeded || r.status == Failed) {
			r.status, r.code, r.Summary = WaitingApproval, CodeNone, "Operator approval required. See jobs approvals."
		} else if pending.Valid {
			if _, err := tx.Exec(ctx, `UPDATE scheduler_approvals SET state='invalid' WHERE id=?`, pending.String); err != nil {
				return err
			}
		}
		if r.status == Succeeded {
			var refusals int
			if err := tx.QueryRow(ctx, `SELECT refusals FROM scheduler_runs WHERE id=?`, c.RunID).Scan(&refusals); err != nil {
				return err
			}
			if n := max(refusals, r.Refusals); n > 0 {
				r.status, r.code = CompletedWithRefusals, CodeRefused
				r.Summary = refusedSummary(n, r.Summary)
			}
		}
		u := r.Usage
		code := r.code
		var refusal any
		switch code {
		case CodePinIntegrity, CodePromptMismatch, CodePinPolicy:
			refusal, code = code, CodeNone
			if strings.HasPrefix(c.Job.Schedule, "every ") || r.code == CodePinIntegrity {
				if err := pauseForPinRefusal(ctx, tx, c, r.code, now); err != nil {
					return err
				}
			}
		}
		if (r.status == Failed && r.code != CodeBreakerOpen) || r.status == WaitingApproval || r.status == CompletedWithRefusals {
			reason := r.code
			if r.status == WaitingApproval {
				reason = codeApprovalRequired
			}
			event = Notification{jobID: c.Job.ID, status: r.status, reason: reason, at: time.Unix(0, now)}
		}
		skipped := r.code == CodeBreakerOpen
		if skipped {
			code = CodeNone
		}
		if err := one(tx.Exec(ctx, `UPDATE scheduler_runs SET status=?,ended_at=?,summary=?,error_code=?,refusal_code=?,breaker_skipped=?,
			input_tokens=input_tokens+?,output_tokens=output_tokens+?,cached_input_tokens=cached_input_tokens+?,
			steps=steps+?,tool_calls=tool_calls+?,approval_id=coalesce(?,approval_id),refusals=max(refusals,?)
			WHERE id=? AND status='running'`, string(r.status), now, boundSummary(r.Summary), string(code), refusal, skipped,
			u.InputTokens, u.OutputTokens, u.CachedInputTokens, u.Steps, u.ToolCalls, pending, r.Refusals, c.RunID)); err != nil {
			return err
		}
		opened, err = reconcileModelBudget(ctx, tx, c, r)
		return err
	})
	if err == nil && c.notify != nil {
		if event.status != "" {
			c.notify(event)
		}
		if opened {
			c.notifyBreaker(s.now())
		}
	}
	return err
}

func boundSummary(value string) string {
	value = safeLine(value)
	if len(value) <= 2048 {
		return value
	}
	return strings.ToValidUTF8(value[:2045], "") + "…"
}

func execute(ctx context.Context, runner Runner, c Claim) (r execution) {
	defer func() {
		if recover() != nil {
			r = execution{status: Failed, code: CodePanic, Result: Result{Summary: "Worker panicked. Inspect the target before retrying."}}
		}
	}()
	result, err := runner(ctx, c)
	r = execution{Result: result, status: Succeeded}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		r.status, r.code, r.Summary = Failed, CodeTimeout, "Run exceeded its time limit."
	case ctx.Err() != nil:
		r.status, r.code, r.Summary = Cancelled, CodeCancelled, "Run cancelled."
	case err != nil:
		r.status, r.code, r.Summary = Failed, CodeExecution, err.Error()
		var refusal runRefusal
		if errors.As(err, &refusal) {
			r.code = refusal.code
		} else if errors.Is(err, ErrApprovalQueue) {
			r.code = CodeApproval
		}
	}
	if !utf8.ValidString(r.Summary) {
		r.Summary = strings.ToValidUTF8(r.Summary, "�")
	}
	return r
}

// Serve runs one claim at a time per slot. It stops claiming immediately on
// shutdown, lets active runs finish during the grace period and then cancels
// them. Runner must honour cancellation before Serve can return.
func (s *Store) Serve(ctx context.Context, runner Runner, opts WorkerOptions) error {
	if opts.Slots == 0 {
		opts.Slots = 1
	}
	if opts.Lease == 0 {
		opts.Lease = 30 * time.Second
	}
	if opts.Heartbeat == 0 {
		opts.Heartbeat = opts.Lease / 3
	}
	if opts.Poll == 0 {
		opts.Poll = time.Second
	}
	if opts.RunTimeout == 0 {
		opts.RunTimeout = 10 * time.Minute
	}
	if opts.ShutdownGrace == 0 {
		opts.ShutdownGrace = 10 * time.Second
	}
	if runner == nil || opts.Slots < 1 || opts.Heartbeat <= 0 || opts.Lease <= opts.Heartbeat ||
		opts.Poll < 0 || opts.RunTimeout < 0 || opts.ShutdownGrace < 0 {
		return errors.New("scheduler: configure positive worker slots, durations and a heartbeat shorter than the lease")
	}
	claimCtx, stopClaims := context.WithCancelCause(ctx)
	defer stopClaims(nil)
	active, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	var guard sync.Mutex
	claimNext := func(owner string) (*Claim, error) {
		if opts.BeforeClaim != nil {
			guard.Lock()
			defer guard.Unlock()
			if claimCtx.Err() != nil {
				return nil, claimCtx.Err()
			}
			if err := opts.BeforeClaim(claimCtx); err != nil {
				stopClaims(err)
				cancel()
				return nil, err
			}
		}
		return s.claimWithEvents(claimCtx, owner, opts.Lease, opts.Notify)
	}
	var workers sync.WaitGroup
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "localhost"
	}
	daemon := host + ":" + strconv.Itoa(os.Getpid()) + ":" + rand.Text()
	startCtx, endStart := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	err = s.beatDaemon(startCtx, daemon, host, opts.Lease)
	endStart()
	if err != nil {
		return fmt.Errorf("record scheduler daemon heartbeat: %w", err)
	}
	stopBeat := s.keepDaemonAlive(daemon, host, opts)
	defer stopBeat()
	workers.Add(opts.Slots)
	for range opts.Slots {
		owner := host + ":" + strconv.Itoa(os.Getpid()) + ":" + rand.Text()
		go func() {
			defer workers.Done()
			s.work(claimCtx, active, runner, owner, opts, claimNext)
		}()
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	<-claimCtx.Done()
	timer := time.NewTimer(opts.ShutdownGrace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		cancel()
		<-done
	}
	if ctx.Err() == nil {
		return context.Cause(claimCtx)
	}
	return nil
}

// beatDaemon records that this daemon is alive for lease from now and
// prunes heartbeats of daemons that stopped without removing theirs.
func (s *Store) beatDaemon(ctx context.Context, token, host string, lease time.Duration) error {
	return s.db.InTx(ctx, func(tx *state.Tx) error {
		now := s.now().UnixNano()
		if _, err := tx.Exec(ctx, `DELETE FROM scheduler_daemons WHERE alive_until<=?`, now); err != nil {
			return err
		}
		// An upsert, so a daemon that stalled past its lease (and was
		// pruned) reappears on its next beat.
		_, err := tx.Exec(ctx, `INSERT INTO scheduler_daemons(token,host,pid,started_at,heartbeat_at,alive_until)
			VALUES(?,?,?,?,?,?) ON CONFLICT(token) DO UPDATE SET heartbeat_at=excluded.heartbeat_at,alive_until=excluded.alive_until`,
			token, host, os.Getpid(), now, now, now+int64(lease))
		return err
	})
}

// keepDaemonAlive renews the daemon heartbeat every opts.Heartbeat until the
// returned stop function runs, which then removes the heartbeat so status
// reports the daemon stopped at once.
func (s *Store) keepDaemonAlive(token, host string, opts WorkerOptions) func() {
	beat, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(opts.Heartbeat)
		defer ticker.Stop()
		for {
			select {
			case <-beat.Done():
				return
			case <-ticker.C:
				ctx, end := context.WithTimeout(beat, opts.Heartbeat)
				err := s.beatDaemon(ctx, token, host, opts.Lease)
				end()
				if err != nil && beat.Err() == nil && opts.OnError != nil {
					opts.OnError(fmt.Errorf("renew scheduler daemon heartbeat: %w", err))
				}
			}
		}
	}()
	return func() {
		stop()
		<-done
		ctx, end := context.WithTimeout(context.Background(), 5*time.Second)
		defer end()
		_, _ = s.db.Exec(ctx, `DELETE FROM scheduler_daemons WHERE token=?`, token)
	}
}

func (s *Store) work(claimCtx, active context.Context, runner Runner, owner string, opts WorkerOptions, claimNext func(string) (*Claim, error)) {
	for claimCtx.Err() == nil {
		// A fresh token per claim also fences a previous attempt by this slot.
		c, err := claimNext(owner + rand.Text())
		delay := opts.Poll
		if err == nil && c != nil {
			var failed bool
			failed, err = s.run(active, runner, *c, opts)
			if !failed && err == nil {
				continue
			}
		}
		if err != nil && claimCtx.Err() == nil {
			if opts.OnError != nil {
				opts.OnError(err)
			}
			delay = max(delay, time.Second)
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-claimCtx.Done():
		}
		timer.Stop()
	}
}

func (s *Store) run(active context.Context, runner Runner, c Claim, opts WorkerOptions) (bool, error) {
	c.pinAuthority = opts.PinAuthority
	ctx, cancel := context.WithTimeout(active, opts.RunTimeout)
	defer cancel()
	beat, stop := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(opts.Heartbeat)
		defer ticker.Stop()
		for {
			select {
			case <-beat.Done():
				done <- nil
				return
			case <-ticker.C:
				renewCtx, end := context.WithTimeout(beat, opts.Heartbeat)
				err := s.renew(renewCtx, c, opts.Lease)
				end()
				if err != nil && beat.Err() == nil {
					cancel()
					done <- fmt.Errorf("renew scheduler lease: %w", err)
					return
				}
			}
		}
	}()
	r := execute(ctx, runner, c)
	stop()
	if err := <-done; err != nil {
		return true, err
	}
	cleanup, end := context.WithTimeout(context.WithoutCancel(active), 5*time.Second)
	defer end()
	return r.status == Failed, s.complete(cleanup, c, r)
}

// refusedSummary leads with the refusal count so the model's own summary
// ("Both actions done.") is not read as the outcome.
func refusedSummary(n int, model string) string {
	noun := "actions"
	if n == 1 {
		noun = "action"
	}
	out := fmt.Sprintf("Completed with %d refused %s.", n, noun)
	if model = strings.TrimSpace(model); model != "" {
		out += ` Model summary: "` + model + `"`
	}
	return out
}
