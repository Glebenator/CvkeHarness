// Package scheduler stores jobs, executions, leases and deferred approvals in SQLite.
package scheduler

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/state"
)

const MinInterval = time.Minute

var (
	ErrNotFound  = errors.New("job or approval not found; check jobs list or jobs approvals for its ID")
	ErrBusy      = errors.New("job has an active run; inspect jobs runs and jobs approvals")
	ErrLeaseLost = errors.New("scheduler lease lost")
)

type Definitions struct {
	Name     string `json:"name"`
	Schedule string `json:"schedule"`
	Prompt   string `json:"prompt"`
}

type Job struct {
	ID string `json:"id"`
	Definitions
	Enabled          bool      `json:"enabled"`
	PauseReason      ErrorCode `json:"pause_reason,omitempty"`
	PauseFix         string    `json:"pause_fix,omitempty"`
	pinEnabled       bool
	State            string     `json:"state"`
	NextRunAt        *time.Time `json:"next_run_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	PromptDigest     *string    `json:"prompt_digest,omitempty"`
	PinnedPolicyHash *string    `json:"pinned_policy_hash,omitempty"`
	ToolAllowlist    *string    `json:"tool_allowlist,omitempty"`
	ProbeSpec        *string    `json:"probe_spec,omitempty"`
	PinStatus        PinStatus  `json:"pin_status,omitempty"`
	pinMAC           []byte
	Probe            *ProbeSpec    `json:"probe,omitempty"`
	LastProbe        *ProbeResult  `json:"last_probe,omitempty"`
	Breaker          *BreakerState `json:"breaker,omitempty"`
	LastRun          *Run          `json:"last_run,omitempty"`
}

type RunStatus string

const (
	Queued                RunStatus = "queued"
	Running               RunStatus = "running"
	CompletedWithRefusals RunStatus = "completed_with_refusals"
	Succeeded             RunStatus = "succeeded"
	Failed                RunStatus = "failed"
	WaitingApproval       RunStatus = "waiting_approval"
	Cancelled             RunStatus = "cancelled"
	Lost                  RunStatus = "lost"
)

type ErrorCode string

const (
	CodeNone           ErrorCode = ""
	CodeExecution      ErrorCode = "execution"
	CodePanic          ErrorCode = "panic"
	CodeTimeout        ErrorCode = "timeout"
	CodeCancelled      ErrorCode = "cancelled"
	CodeLeaseLost      ErrorCode = "lease_lost"
	CodeRejected       ErrorCode = "approval_rejected"
	CodeExpired        ErrorCode = "approval_expired"
	CodePolicy         ErrorCode = "policy_changed"
	CodeApprovalLimit  ErrorCode = "approval_limit"
	CodeActionReplay   ErrorCode = "action_replay"
	CodeRefused        ErrorCode = "action_refused"
	CodeSandbox        ErrorCode = "sandbox_unavailable"
	CodeTokenBudget    ErrorCode = "token_budget"
	CodeApproval       ErrorCode = "approval_queue"
	CodePinIntegrity   ErrorCode = "pin_integrity"
	CodePromptMismatch ErrorCode = "prompt_mismatch"
	CodeBreakerOpen    ErrorCode = "breaker_open"
	CodePinPolicy      ErrorCode = "pin_policy_mismatch"
)

type Usage struct {
	InputTokens       int `json:"input_tokens"`
	OutputTokens      int `json:"output_tokens"`
	CachedInputTokens int `json:"cached_input_tokens"`
	Steps             int `json:"steps"`
	ToolCalls         int `json:"tool_calls"`
}

type Run struct {
	ID        string     `json:"id"`
	JobID     string     `json:"job_id"`
	Status    RunStatus  `json:"status"`
	QueuedAt  time.Time  `json:"queued_at"`
	StartedAt *time.Time `json:"started_at,omitempty"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	Summary   string     `json:"summary,omitempty"`
	Usage     Usage      `json:"usage"`
	ErrorCode ErrorCode  `json:"error_code,omitempty"`
}

// Store holds the scheduler domain. The caller owns the underlying state.Store.
type Store struct {
	db  *state.Store
	now func() time.Time
}

func New(ctx context.Context, db *state.Store, now func() time.Time) (*Store, error) {
	if err := db.Migrate(ctx, migration); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Store{db: db, now: now}, nil
}

var migration = state.Migration{Domain: "scheduler", Steps: []state.Step{state.SQL(
	`CREATE TABLE scheduler_jobs (
		id TEXT PRIMARY KEY, name TEXT NOT NULL, schedule TEXT NOT NULL, prompt TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
		pause_reason TEXT CHECK(pause_reason IN ('pin_integrity','prompt_mismatch','pin_policy_mismatch')),
		created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
		next_run_at INTEGER, last_manual_at INTEGER, claimed_by TEXT, lease_until INTEGER, heartbeat_at INTEGER,
		prompt_digest TEXT, pinned_policy_hash TEXT, tool_allowlist TEXT, probe_spec TEXT
	) STRICT`,
	`CREATE TABLE scheduler_runs (
		id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES scheduler_jobs(id) ON DELETE CASCADE,
		status TEXT NOT NULL CHECK(status IN ('queued','running','succeeded','completed_with_refusals','failed','waiting_approval','cancelled','lost')),
		queued_at INTEGER NOT NULL, started_at INTEGER, ended_at INTEGER, approval_id TEXT,
		summary TEXT NOT NULL DEFAULT '', input_tokens INTEGER NOT NULL DEFAULT 0,
		output_tokens INTEGER NOT NULL DEFAULT 0, cached_input_tokens INTEGER NOT NULL DEFAULT 0,
		steps INTEGER NOT NULL DEFAULT 0, tool_calls INTEGER NOT NULL DEFAULT 0,
		error_code TEXT NOT NULL DEFAULT '' CHECK(error_code IN ('','execution','panic','timeout','cancelled',
			'lease_lost','approval_rejected','approval_expired','policy_changed','approval_queue','approval_limit','action_replay','action_refused','sandbox_unavailable','token_budget')),
		had_refusal INTEGER NOT NULL DEFAULT 0 CHECK(had_refusal IN (0,1))
	) STRICT`,
	`CREATE UNIQUE INDEX scheduler_active_run ON scheduler_runs(job_id)
		WHERE status IN ('queued','running','waiting_approval')`,
	`CREATE INDEX scheduler_run_history ON scheduler_runs(job_id, queued_at DESC)`,
	`CREATE TABLE scheduler_approvals (
		id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES scheduler_runs(id) ON DELETE CASCADE,
		request TEXT NOT NULL, expires_at INTEGER NOT NULL, policy_hash TEXT NOT NULL, card_mac TEXT NOT NULL, request_mac TEXT NOT NULL,
		state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','approved','rejected','expired','invalid')),
		grant_id TEXT UNIQUE, grant_until INTEGER, grant_mac TEXT
	) STRICT`,
	`CREATE UNIQUE INDEX scheduler_pending_approval ON scheduler_approvals(run_id) WHERE state='pending'`,
), state.SQL(
	`ALTER TABLE scheduler_jobs ADD COLUMN pin_mac BLOB`,
	`ALTER TABLE scheduler_runs ADD COLUMN refusal_code TEXT CHECK(refusal_code IN ('pin_integrity','prompt_mismatch','pin_policy_mismatch'))`,
	`CREATE TABLE scheduler_policy_ack (
		id INTEGER PRIMARY KEY CHECK(id=1), hash TEXT NOT NULL, mac BLOB NOT NULL
	) STRICT`,
	`CREATE TABLE scheduler_policy_bootstrap (
		id INTEGER PRIMARY KEY CHECK(id=1)
	) STRICT`,
	`CREATE TABLE scheduler_webhook_failure (
		id INTEGER PRIMARY KEY CHECK(id=1), failed_at INTEGER NOT NULL, count INTEGER NOT NULL
	) STRICT`,
), state.SQL(
	`ALTER TABLE scheduler_runs ADD COLUMN probe_health TEXT CHECK(probe_health IN
		('healthy','start_failed','timed_out','exit_code_mismatch','stdout_regex_mismatch','stdout_truncated'))`,
	`ALTER TABLE scheduler_runs ADD COLUMN probe_at INTEGER`,
	`ALTER TABLE scheduler_runs ADD COLUMN probe_exit_code INTEGER`,
	`ALTER TABLE scheduler_runs ADD COLUMN llm_window INTEGER`,
	`ALTER TABLE scheduler_runs ADD COLUMN llm_runs INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE scheduler_runs ADD COLUMN llm_tokens INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE scheduler_runs ADD COLUMN breaker_notified_window INTEGER`,
	`ALTER TABLE scheduler_runs ADD COLUMN breaker_skipped INTEGER NOT NULL DEFAULT 0 CHECK(breaker_skipped IN (0,1))`,
	`CREATE INDEX scheduler_probe_budget ON scheduler_runs(job_id,llm_window) WHERE llm_window IS NOT NULL`,
	`CREATE INDEX scheduler_probe_history ON scheduler_runs(job_id,probe_at DESC) WHERE probe_at IS NOT NULL`,
), state.SQL(
	`CREATE TABLE scheduler_actions (
		run_id TEXT NOT NULL REFERENCES scheduler_runs(id) ON DELETE CASCADE,
		action_key TEXT NOT NULL, grant_id TEXT NOT NULL UNIQUE REFERENCES scheduler_approvals(grant_id) ON DELETE CASCADE,
		result BLOB, result_mac TEXT, PRIMARY KEY(run_id,action_key)
	) STRICT`,
	`CREATE TABLE scheduler_daemons (
		token TEXT PRIMARY KEY, host TEXT NOT NULL, pid INTEGER NOT NULL, started_at INTEGER NOT NULL,
		heartbeat_at INTEGER NOT NULL, alive_until INTEGER NOT NULL
	) STRICT`,
)}}

func nextRun(schedule string, now time.Time) (time.Time, error) {
	kind, spec, _ := strings.Cut(schedule, " ")
	switch kind {
	case "every":
		d, err := time.ParseDuration(strings.TrimSpace(spec))
		if err == nil && d >= MinInterval {
			next := now.Add(d)
			if time.Unix(0, next.UnixNano()).Equal(next) {
				return next.UTC(), nil
			}
		}
		return time.Time{}, errors.New("use an every interval of at least 1m within the supported time range")
	case "at":
		at, err := time.Parse(time.RFC3339, strings.TrimSpace(spec))
		if err == nil && time.Unix(0, at.UnixNano()).Equal(at) {
			return at.UTC(), nil
		}
		return time.Time{}, errors.New("use at followed by a supported RFC3339 time, such as at 2030-01-01T12:00:00Z")
	default:
		return time.Time{}, errors.New("use every <duration> or at <RFC3339 time>")
	}
}

func normalize(def Definitions, now time.Time) (Definitions, time.Time, error) {
	def.Name = strings.TrimSpace(safeLine(def.Name))
	def.Prompt = strings.TrimSpace(secrets.Mask(termui.Sanitize(secrets.Mask(def.Prompt))))
	def.Schedule = strings.Join(strings.Fields(def.Schedule), " ")
	if def.Name == "" || len(def.Name) > 256 || def.Prompt == "" || len(def.Prompt) > 1<<20 {
		return def, time.Time{}, errors.New("provide a name (at most 256 bytes) and a prompt (at most 1 MiB)")
	}
	next, err := nextRun(def.Schedule, now)
	return def, next, err
}

func safeLine(value string) string {
	return secrets.Mask(termui.SanitizeLine(secrets.Mask(value)))
}

func (s *Store) Create(ctx context.Context, def Definitions) (Job, error) {
	now := s.now()
	def, next, err := normalize(def, now)
	if err != nil {
		return Job{}, err
	}
	id := rand.Text()
	_, err = s.db.Exec(ctx, `INSERT INTO scheduler_jobs(id,name,schedule,prompt,created_at,updated_at,next_run_at)
		VALUES(?,?,?,?,?,?,?)`, id, def.Name, def.Schedule, def.Prompt, now.UnixNano(), now.UnixNano(), next.UnixNano())
	if err != nil {
		return Job{}, err
	}
	return s.Get(ctx, id)
}

// CreatePinned creates the definition and authenticated pins atomically.
func (s *Store) CreatePinned(ctx context.Context, def Definitions, names []string, auth authority.Authority) (Job, error) {
	return s.CreatePinnedProbe(ctx, def, names, nil, auth)
}

func (s *Store) CreatePinnedProbe(ctx context.Context, def Definitions, names []string, probe *ProbeSpec, auth authority.Authority) (Job, error) {
	encoded, err := encodeProbe(probe)
	if err != nil {
		return Job{}, err
	}
	if err := validatePinnedText(def.Prompt); err != nil {
		return Job{}, err
	}
	now := s.now()
	prompt := def.Prompt
	def, next, err := normalize(def, now)
	if err != nil {
		return Job{}, err
	}
	def.Prompt = prompt
	id := rand.Text()
	err = s.db.InTx(ctx, func(tx *state.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO scheduler_jobs(id,name,schedule,prompt,created_at,updated_at,next_run_at,probe_spec)
			VALUES(?,?,?,?,?,?,?,?)`, id, def.Name, def.Schedule, def.Prompt, now.UnixNano(), now.UnixNano(), next.UnixNano(), valueOrNull(encoded))
		if err != nil {
			return err
		}
		return s.writePins(ctx, tx, Job{ID: id, Definitions: def, ProbeSpec: encoded, pinEnabled: true}, names, auth)
	})
	if err != nil {
		return Job{}, err
	}
	return s.Get(ctx, id)
}

// Update replaces the definition, resetting the next slot when the schedule changes.
func (s *Store) Update(ctx context.Context, id string, def Definitions) error {
	now := s.now()
	def, next, err := normalize(def, now)
	if err != nil {
		return err
	}
	return one(s.db.Exec(ctx, `UPDATE scheduler_jobs SET name=?, prompt=?, updated_at=?,
		next_run_at=CASE WHEN schedule<>? THEN ? ELSE next_run_at END, schedule=? WHERE id=?`,
		def.Name, def.Prompt, now.UnixNano(), def.Schedule, next.UnixNano(), def.Schedule, id))
}

// SetEnabled authenticates the existing pin record before changing the
// operator-controlled enabled flag. Repin clears an automatic pause.
func (s *Store) SetEnabled(ctx context.Context, id string, enabled bool, auth authority.Authority) error {
	return s.db.InTx(ctx, func(tx *state.Tx) error {
		j, err := scanJob(tx.QueryRow(ctx, `SELECT `+jobColumns+` FROM scheduler_jobs WHERE id=?`, id))
		if err != nil {
			return err
		}
		if enabled && j.PauseReason != CodeNone {
			return fmt.Errorf("job paused (%s); run %s", j.PauseReason, j.PauseFix)
		}
		ok, err := j.verifyPinMAC(ctx, auth)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s; run jobs repin %s", PinsIntegrityFailed, id)
		}
		j.pinEnabled = enabled
		mac, err := auth.RecordMAC(ctx, pinDomain, j.pinFields())
		if err != nil {
			return err
		}
		return one(tx.Exec(ctx, `UPDATE scheduler_jobs SET enabled=?,pin_mac=?,updated_at=? WHERE id=?`,
			enabled, mac, s.now().UnixNano(), id))
	})
}

// Remove deletes an idle job and its history.
func (s *Store) Remove(ctx context.Context, id string) error {
	return s.db.InTx(ctx, func(tx *state.Tx) error {
		if _, err := idle(ctx, tx, id); err != nil {
			return err
		}
		return one(tx.Exec(ctx, `DELETE FROM scheduler_jobs WHERE id=?`, id))
	})
}

// RunNow queues one operator-triggered run without changing the regular schedule.
func (s *Store) RunNow(ctx context.Context, id string) (string, error) {
	runID := rand.Text()
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		job, err := idle(ctx, tx, id)
		if err != nil {
			return err
		}
		if !job.Enabled {
			return errors.New("job is paused; resume the job before using run-now")
		}
		now := s.now()
		if _, err := nextRun(job.Schedule, now); err != nil {
			return err
		}
		err = one(tx.Exec(ctx, `UPDATE scheduler_jobs SET last_manual_at=? WHERE id=?
			AND (last_manual_at IS NULL OR last_manual_at<=?)`, now.UnixNano(), id, now.Add(-MinInterval).UnixNano()))
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("run-now is limited to one request per job every %s; try again later", MinInterval)
		}
		if err != nil {
			return err
		}
		return insertRun(ctx, tx, id, runID, now)
	})
	if err != nil {
		return "", err
	}
	return runID, nil
}

func idle(ctx context.Context, tx *state.Tx, id string) (Job, error) {
	job, err := scanJob(tx.QueryRow(ctx, `SELECT `+jobColumns+` FROM scheduler_jobs WHERE id=?`, id))
	if err != nil {
		return job, err
	}
	var active bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scheduler_runs WHERE job_id=?
		AND status IN ('queued','running','waiting_approval'))`, id).Scan(&active)
	if err == nil && active {
		err = ErrBusy
	}
	return job, err
}

func insertRun(ctx context.Context, tx *state.Tx, jobID, runID string, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO scheduler_runs(id,job_id,status,queued_at) VALUES(?,?,'queued',?)`,
		runID, jobID, now.UnixNano())
	return err
}

func one(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

func asTime(ns sql.NullInt64) *time.Time {
	if !ns.Valid {
		return nil
	}
	t := time.Unix(0, ns.Int64).UTC()
	return &t
}
