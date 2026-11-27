package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const jobColumns = `id,name,schedule,prompt,enabled,next_run_at,created_at,updated_at,
	prompt_digest,pinned_policy_hash,tool_allowlist,probe_spec,pin_mac,coalesce(pause_reason,'')`

const runColumns = `id,job_id,status,queued_at,started_at,ended_at,summary,
	input_tokens,output_tokens,cached_input_tokens,steps,tool_calls,CASE WHEN breaker_skipped=1 THEN 'breaker_open' ELSE coalesce(refusal_code,error_code) END`

type scanner interface{ Scan(...any) error }

func scanJob(row scanner) (Job, error) {
	var j Job
	var next sql.NullInt64
	var created, updated int64
	err := row.Scan(&j.ID, &j.Name, &j.Schedule, &j.Prompt, &j.pinEnabled, &next, &created, &updated,
		&j.PromptDigest, &j.PinnedPolicyHash, &j.ToolAllowlist, &j.ProbeSpec, &j.pinMAC, &j.PauseReason)
	if errors.Is(err, sql.ErrNoRows) {
		return j, ErrNotFound
	}
	j.Enabled = j.pinEnabled && j.PauseReason == CodeNone
	if j.PauseReason != CodeNone {
		j.PauseFix = "jobs repin " + j.ID
	}
	j.Probe, _ = decodeProbe(j.ProbeSpec)
	j.NextRunAt, j.CreatedAt, j.UpdatedAt = asTime(next), time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	return j, err
}

func scanRun(row scanner) (Run, error) {
	var r Run
	var queued int64
	var started, ended sql.NullInt64
	err := row.Scan(&r.ID, &r.JobID, &r.Status, &queued, &started, &ended, &r.Summary,
		&r.Usage.InputTokens, &r.Usage.OutputTokens, &r.Usage.CachedInputTokens, &r.Usage.Steps, &r.Usage.ToolCalls, &r.ErrorCode)
	r.QueuedAt, r.StartedAt, r.EndedAt = time.Unix(0, queued).UTC(), asTime(started), asTime(ended)
	return r, err
}

func collect[T any](rows *sql.Rows, err error, scan func(scanner) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values := []T{}
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, item)
	}
	return values, rows.Err()
}

func (s *Store) Get(ctx context.Context, id string) (Job, error) {
	j, err := scanJob(s.db.QueryRow(ctx, `SELECT `+jobColumns+` FROM scheduler_jobs WHERE id=?`, id))
	if err != nil {
		return j, err
	}
	err = s.decorate(ctx, &j)
	return j, err
}

func (s *Store) List(ctx context.Context) ([]Job, error) {
	rows, err := s.db.Query(ctx, `SELECT `+jobColumns+` FROM scheduler_jobs ORDER BY name,id`)
	jobs, err := collect(rows, err, scanJob)
	if err != nil {
		return nil, err
	}
	for i := range jobs {
		if err := s.decorate(ctx, &jobs[i]); err != nil {
			return nil, err
		}
	}
	return jobs, nil
}

func (s *Store) decorate(ctx context.Context, j *Job) error {
	r, err := scanRun(s.db.QueryRow(ctx, `SELECT `+runColumns+` FROM scheduler_runs WHERE job_id=?
		ORDER BY (status IN ('queued','running','waiting_approval')) DESC,queued_at DESC,rowid DESC LIMIT 1`, j.ID))
	if err == nil {
		j.LastRun = &r
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if j.ProbeSpec != nil {
		var probe ProbeResult
		var at int64
		var exit sql.NullInt64
		err := s.db.QueryRow(ctx, `SELECT probe_health,probe_at,probe_exit_code FROM scheduler_runs
			WHERE job_id=? AND probe_at IS NOT NULL ORDER BY probe_at DESC,rowid DESC LIMIT 1`, j.ID).
			Scan(&probe.Health, &at, &exit)
		if err == nil {
			probe.At = time.Unix(0, at).UTC()
			if exit.Valid {
				code := int(exit.Int64)
				probe.ExitCode = &code
			}
			j.LastProbe = &probe
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	switch {
	case j.PauseReason != CodeNone:
		j.State = "paused"
	case r.Status == WaitingApproval:
		j.State = string(WaitingApproval)
	case !j.Enabled:
		j.State = "paused"
	case r.Status == Queued || r.Status == Running:
		j.State = string(r.Status)
	case r.Status == Failed || r.Status == Cancelled || r.Status == Lost:
		j.State = string(r.Status)
	case j.NextRunAt == nil:
		j.State = "complete"
	default:
		j.State = "scheduled"
	}
	return nil
}

// Runs lists up to limit recent runs, for all jobs when jobID is empty.
func (s *Store) Runs(ctx context.Context, jobID string, limit int) ([]Run, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(ctx, `SELECT `+runColumns+` FROM scheduler_runs WHERE (?='' OR job_id=?)
		ORDER BY queued_at DESC,rowid DESC LIMIT ?`, jobID, jobID, limit)
	return collect(rows, err, scanRun)
}

type Owner struct {
	Token      string    `json:"token"`
	JobID      string    `json:"job_id"`
	Heartbeat  time.Time `json:"heartbeat"`
	LeaseUntil time.Time `json:"lease_until"`
}

// Daemon is a live "daemon run" process, from its own heartbeat: a daemon
// with no job leased is still running.
type Daemon struct {
	Token      string    `json:"token"`
	Host       string    `json:"host"`
	PID        int       `json:"pid"`
	StartedAt  time.Time `json:"started_at"`
	Heartbeat  time.Time `json:"heartbeat"`
	AliveUntil time.Time `json:"alive_until"`
}

type Snapshot struct {
	Daemons          []Daemon        `json:"daemons"`
	Owners           []Owner         `json:"owners"`
	QueueDepth       int             `json:"queue_depth"`
	PendingApprovals int             `json:"pending_approvals"`
	Jobs             []Job           `json:"jobs"`
	WebhookFailure   *WebhookFailure `json:"webhook_failure,omitempty"`
}

func (s *Store) Status(ctx context.Context) (Snapshot, error) {
	now := s.now().UnixNano()
	rows, err := s.db.Query(ctx, `SELECT claimed_by,id,heartbeat_at,lease_until FROM scheduler_jobs
		WHERE lease_until>? ORDER BY id`, now)
	owners, err := collect(rows, err, func(row scanner) (Owner, error) {
		var o Owner
		var beat, lease int64
		err := row.Scan(&o.Token, &o.JobID, &beat, &lease)
		o.Heartbeat, o.LeaseUntil = time.Unix(0, beat).UTC(), time.Unix(0, lease).UTC()
		return o, err
	})
	if err != nil {
		return Snapshot{}, err
	}
	rows, err = s.db.Query(ctx, `SELECT token,host,pid,started_at,heartbeat_at,alive_until FROM scheduler_daemons
		WHERE alive_until>? ORDER BY started_at,token`, now)
	daemons, err := collect(rows, err, func(row scanner) (Daemon, error) {
		var d Daemon
		var started, beat, alive int64
		err := row.Scan(&d.Token, &d.Host, &d.PID, &started, &beat, &alive)
		d.StartedAt, d.Heartbeat, d.AliveUntil = time.Unix(0, started).UTC(), time.Unix(0, beat).UTC(), time.Unix(0, alive).UTC()
		return d, err
	})
	if err != nil {
		return Snapshot{}, err
	}
	status := Snapshot{Daemons: daemons, Owners: owners}
	err = s.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM scheduler_jobs j LEFT JOIN scheduler_runs r ON r.job_id=j.id
			AND r.status IN ('queued','running','waiting_approval') WHERE j.enabled=1 AND j.pause_reason IS NULL AND
			(r.status='queued' OR (r.id IS NULL AND j.next_run_at<=?) OR (r.status='running' AND j.lease_until<=?))),
		(SELECT count(*) FROM scheduler_approvals a JOIN scheduler_runs r ON r.approval_id=a.id
			WHERE r.status='waiting_approval' AND a.state='pending' AND a.expires_at>?)`, now, now, now).
		Scan(&status.QueueDepth, &status.PendingApprovals)
	if err != nil {
		return status, err
	}
	status.Jobs, err = s.List(ctx)
	if err != nil {
		return status, err
	}
	var failure WebhookFailure
	var last int64
	err = s.db.QueryRow(ctx, `SELECT failed_at,count FROM scheduler_webhook_failure WHERE id=1`).Scan(&last, &failure.Count)
	if errors.Is(err, sql.ErrNoRows) {
		return status, nil
	}
	if err == nil {
		failure.LastAt = time.Unix(0, last).UTC()
		status.WebhookFailure = &failure
	}
	return status, err
}

// DaemonRunning reports whether any daemon heartbeat is live.
func (s Snapshot) DaemonRunning() bool { return len(s.Daemons) > 0 }

type WebhookFailure struct {
	Count  int       `json:"count"`
	LastAt time.Time `json:"last_at"`
}

func (s *Store) RecordWebhookFailure(ctx context.Context) error {
	return s.RecordWebhookFailures(ctx, 1)
}

// RecordWebhookFailures adds the discarded deliveries in one transaction.
func (s *Store) RecordWebhookFailures(ctx context.Context, count int) error {
	if count <= 0 {
		return nil
	}
	_, err := s.db.Exec(ctx, `INSERT INTO scheduler_webhook_failure(id,failed_at,count) VALUES(1,?,?)
		ON CONFLICT(id) DO UPDATE SET failed_at=max(failed_at,excluded.failed_at),count=count+excluded.count`, s.now().UnixNano(), count)
	return err
}
