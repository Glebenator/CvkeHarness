package scheduler

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/state"
)

type testClock struct{ nanos atomic.Int64 }

func (c *testClock) now() time.Time          { return time.Unix(0, c.nanos.Load()).UTC() }
func (c *testClock) advance(d time.Duration) { c.nanos.Add(int64(d)) }

func setup(t *testing.T) (*Store, *testClock) {
	t.Helper()
	clock := &testClock{}
	clock.nanos.Store(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC).UnixNano())
	db, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	check(t, err)
	t.Cleanup(func() { db.Close() })
	s, err := New(t.Context(), db, clock.now)
	check(t, err)
	return s, clock
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func add(t *testing.T, s *Store, name, schedule string) Job {
	t.Helper()
	j, err := s.Create(t.Context(), Definitions{Name: name, Schedule: schedule, Prompt: "Check scheduled state."})
	check(t, err)
	return j
}

func take(t *testing.T, s *Store, owner string) Claim {
	t.Helper()
	c, err := s.claim(t.Context(), owner, time.Minute)
	check(t, err)
	if c == nil {
		t.Fatal("expected work")
	}
	return *c
}

func last(t *testing.T, s *Store, job string) Run {
	t.Helper()
	runs, err := s.Runs(t.Context(), job, 1)
	check(t, err)
	if len(runs) != 1 {
		t.Fatalf("runs = %v", runs)
	}
	return runs[0]
}

func TestWorkersRaceForOneClaim(t *testing.T) {
	s, clock := setup(t)
	db, err := state.Open(s.db.Path())
	check(t, err)
	defer db.Close()
	other, err := New(t.Context(), db, clock.now)
	check(t, err)
	j := add(t, s, "race", "every 1m")
	for i := range 24 {
		clock.advance(time.Minute)
		start := make(chan struct{})
		type result struct {
			c   *Claim
			err error
		}
		results := make(chan result, 2)
		for n, store := range []*Store{s, other} {
			go func() {
				<-start
				c, err := store.claim(t.Context(), fmt.Sprintf("worker:7:%d-%d", i, n), time.Minute)
				results <- result{c, err}
			}()
		}
		close(start)
		a, b := <-results, <-results
		check(t, a.err)
		check(t, b.err)
		if (a.c == nil) == (b.c == nil) {
			t.Fatalf("expected exactly one claim, got %+v and %+v", a, b)
		}
		winner := a.c
		if winner == nil {
			winner = b.c
		}
		if winner.Job.ID != j.ID {
			t.Fatalf("claimed %+v", winner)
		}
		check(t, s.complete(t.Context(), *winner, execution{status: Succeeded}))
	}
}

func TestTakeoverCancelsOldWorkerAndFencesItsResults(t *testing.T) {
	s, clock := setup(t)
	j := add(t, s, "one-shot", "at 2030-01-01T00:00:00Z")
	old := take(t, s, "old:1:abc")
	ctx := t.Context()
	started, cancelled := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := s.run(ctx, func(ctx context.Context, _ Claim) (Result, error) {
			close(started)
			<-ctx.Done()
			close(cancelled)
			return Result{Summary: "late write"}, nil
		}, old, WorkerOptions{Heartbeat: 10 * time.Millisecond, Lease: time.Minute, RunTimeout: 10 * time.Minute})
		done <- err
	}()
	<-started
	clock.advance(time.Minute)
	fresh, err := s.claim(ctx, "new:2:def", time.Minute)
	check(t, err)
	if fresh != nil {
		t.Fatal("lost one-shot was retried automatically")
	}
	select {
	case <-cancelled:
	case <-time.After(time.Minute):
		t.Fatal("job context was not cancelled on failed renewal")
	}
	if err := <-done; !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("renewal error = %v", err)
	}
	if err := s.complete(ctx, old, execution{status: Succeeded}); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("late completion = %v", err)
	}
	retry, err := s.RunNow(ctx, j.ID)
	check(t, err)
	c := take(t, s, "retry")
	if c.RunID != retry || c.RunID == old.RunID {
		t.Fatalf("unexpected manual retry: %+v", c)
	}
	check(t, s.complete(ctx, c, execution{status: Succeeded}))
	runs, err := s.Runs(ctx, j.ID, 5)
	check(t, err)
	if len(runs) != 2 || runs[0].Status != Succeeded || runs[1].Status != Lost {
		t.Fatalf("runs = %+v", runs)
	}
}

func TestCompletionPreservesPauseAndUpdate(t *testing.T) {
	s, clock := setup(t)
	auth := pinTestAuthority(t, s)
	j, err := s.CreatePinned(t.Context(), Definitions{"initial", "every 1m", "initial prompt"}, nil, auth)
	check(t, err)
	clock.advance(time.Minute)
	c := take(t, s, "worker:1:first")
	updated := Definitions{Name: "updated", Schedule: "every 4m", Prompt: "New prompt"}
	check(t, s.SetEnabled(t.Context(), j.ID, false, auth))
	check(t, s.Update(t.Context(), j.ID, updated))
	check(t, s.complete(t.Context(), c, execution{status: Succeeded}))
	dbJob, err := s.Get(t.Context(), j.ID)
	check(t, err)
	if dbJob.Enabled || dbJob.Definitions != updated || !dbJob.NextRunAt.Equal(clock.now().Add(4*time.Minute)) ||
		dbJob.LastRun == nil || dbJob.LastRun.Status != Succeeded {
		t.Fatalf("completion overwrote job definition or failed to record execution: %+v", dbJob)
	}
}

func TestIntervalsMissedSlotsAndRunNow(t *testing.T) {
	s, clock := setup(t)
	ctx := t.Context()
	auth := pinTestAuthority(t, s)
	j, err := s.CreatePinned(ctx, Definitions{"recurring", "every 1m", "recurring prompt"}, nil, auth)
	check(t, err)
	var invalid = Definitions{Name: "short", Schedule: "every 59s", Prompt: "never runs"}
	if _, err := s.Create(ctx, invalid); err == nil {
		t.Fatal("accepted short schedule")
	}
	if err := s.Update(ctx, j.ID, invalid); err == nil {
		t.Fatal("updated to short schedule")
	}
	clock.advance(15 * time.Minute)
	c := take(t, s, "worker:1:recurring")
	check(t, s.complete(ctx, c, execution{status: Succeeded}))
	j, err = s.Get(ctx, j.ID)
	check(t, err)
	if !j.NextRunAt.Equal(clock.now().Add(time.Minute)) {
		t.Fatalf("next slot = %v", j.NextRunAt)
	}
	next, err := s.claim(ctx, "worker:1:again", time.Minute)
	check(t, err)
	if next != nil {
		t.Fatal("missed recurring slots queued")
	}
	oneShot := add(t, s, "one-shot", "at 2030-01-01T00:00:00Z")
	c = take(t, s, "worker:1:one-shot")
	check(t, s.complete(ctx, c, execution{status: Succeeded}))
	next, err = s.claim(ctx, "worker:1:again", time.Minute)
	check(t, err)
	if next != nil {
		t.Fatal("one-shot ran twice")
	}
	if _, err := s.RunNow(ctx, oneShot.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RunNow(ctx, oneShot.ID); !errors.Is(err, ErrBusy) {
		t.Fatalf("queued run guard: %v", err)
	}
	c = take(t, s, "worker:1:manual")
	if _, err := s.RunNow(ctx, oneShot.ID); !errors.Is(err, ErrBusy) {
		t.Fatalf("running guard: %v", err)
	}
	check(t, s.complete(ctx, c, execution{status: Succeeded}))
	if _, err := s.RunNow(ctx, oneShot.ID); err == nil || !strings.Contains(err.Error(), "limited") {
		t.Fatalf("rate limit: %v", err)
	}
	check(t, s.SetEnabled(ctx, j.ID, false, auth))
	if _, err := s.RunNow(ctx, j.ID); err == nil {
		t.Fatal("queued a paused job")
	}

	// Simulate an invalid schedule already present in the database.
	check(t, s.SetEnabled(ctx, j.ID, true, auth))
	_, err = s.db.Exec(ctx, `UPDATE scheduler_jobs SET schedule='every 5s',next_run_at=? WHERE id=?`, clock.now().UnixNano(), j.ID)
	check(t, err)
	next, err = s.claim(ctx, "worker:1:invalid", time.Minute)
	check(t, err)
	if next != nil || last(t, s, j.ID).Status != Failed {
		t.Fatal("worker executed invalid saved schedule")
	}
}

func TestPanicIsolationAndGracefulShutdown(t *testing.T) {
	s, clock := setup(t)
	panicJob := add(t, s, "panic", "at 2030-01-01T00:00:00Z")
	nextJob := add(t, s, "next", "every 1m")
	clock.advance(time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.Serve(ctx, func(ctx context.Context, c Claim) (Result, error) {
			switch c.Job.ID {
			case panicJob.ID:
				panic("runner failure")
			case nextJob.ID:
				close(started)
			}
			<-ctx.Done()
			return Result{}, ctx.Err()
		}, WorkerOptions{Poll: time.Millisecond, ShutdownGrace: 15 * time.Millisecond})
	}()
	select {
	case <-started:
	case <-time.After(time.Minute):
		t.Fatal("panic stopped worker")
	}
	cancel()
	select {
	case err := <-done:
		check(t, err)
	case <-time.After(time.Minute):
		t.Fatal("worker did not shut down")
	}
	if r := last(t, s, panicJob.ID); r.ErrorCode != CodePanic {
		t.Fatalf("panic result: %+v", r)
	}
	if r := last(t, s, nextJob.ID); r.Status != Cancelled {
		t.Fatalf("cancelled result: %+v", r)
	}
	status, err := s.Status(t.Context())
	check(t, err)
	if len(status.Owners) != 0 {
		t.Fatalf("leases not released: %+v", status)
	}
}

func TestBackoffHonoursCancellation(t *testing.T) {
	s, _ := setup(t)
	add(t, s, "fails", "at 2030-01-01T00:00:00Z")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.Serve(ctx, func(context.Context, Claim) (Result, error) {
			close(started)
			return Result{}, errors.New("failed")
		}, WorkerOptions{Poll: time.Hour, ShutdownGrace: time.Second})
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		check(t, err)
	case <-time.After(time.Minute): // the backoff is an hour
		t.Fatal("worker waited out its backoff")
	}
}

// TestIdleDaemonReportsRunning: a daemon with no job to lease is still
// running; its own heartbeat says so until it stops or the heartbeat lapses.
func TestIdleDaemonReportsRunning(t *testing.T) {
	s, clock := setup(t)
	status, err := s.Status(t.Context())
	check(t, err)
	if status.DaemonRunning() {
		t.Fatalf("no daemon yet: %+v", status.Daemons)
	}
	// A heartbeat that is not renewed in time no longer counts, and the
	// next beat of any daemon prunes it.
	check(t, s.beatDaemon(t.Context(), "stalled", "h", time.Minute))
	clock.advance(2 * time.Minute)
	status, err = s.Status(t.Context())
	check(t, err)
	if status.DaemonRunning() {
		t.Fatalf("lapsed heartbeat counted as running: %+v", status.Daemons)
	}
	// The stalled daemon's next beat brings it back.
	check(t, s.beatDaemon(t.Context(), "stalled", "h", time.Minute))
	status, err = s.Status(t.Context())
	check(t, err)
	if len(status.Daemons) != 1 || status.Daemons[0].Token != "stalled" {
		t.Fatalf("resumed heartbeat: %+v", status.Daemons)
	}
	_, err = s.db.Exec(t.Context(), `DELETE FROM scheduler_daemons`)
	check(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- s.Serve(ctx, func(context.Context, Claim) (Result, error) {
			return Result{}, errors.New("no job should run")
		}, WorkerOptions{Poll: time.Millisecond, Lease: time.Minute})
	}()
	for {
		status, err = s.Status(t.Context())
		check(t, err)
		if status.DaemonRunning() {
			break
		}
		time.Sleep(time.Millisecond)
	}
	d := status.Daemons[0]
	if len(status.Daemons) != 1 || len(status.Owners) != 0 || d.Host == "" || d.PID == 0 ||
		!d.AliveUntil.Equal(d.Heartbeat.Add(time.Minute)) {
		t.Fatalf("idle daemon status: %+v", status)
	}
	cancel()
	check(t, <-done)
	status, err = s.Status(t.Context())
	check(t, err)
	if status.DaemonRunning() {
		t.Fatalf("stopped daemon still reported: %+v", status.Daemons)
	}
}

func TestExpiredClaimRetiresStagedApprovalAndLeavesPausedJobIdle(t *testing.T) {
	s, clock := setup(t)
	ctx := t.Context()
	auth := testAuthority(t, s, "reasonable")
	j, err := s.CreatePinned(ctx, Definitions{"paused", "every 1m", "Check."}, nil, auth)
	check(t, err)
	clock.advance(time.Minute)
	c := take(t, s, "old")
	_, err = s.db.Exec(ctx, `INSERT INTO scheduler_approvals(id,run_id,request,expires_at,policy_hash,card_mac,request_mac)
		VALUES('staged',?,'{}',?,'','','')`, c.RunID, clock.now().Add(time.Hour).UnixNano())
	check(t, err)
	check(t, s.SetEnabled(ctx, j.ID, false, auth))
	clock.advance(time.Minute)
	next, err := s.claim(ctx, "new", time.Minute)
	check(t, err)
	if next != nil || last(t, s, j.ID).Status != Lost {
		t.Fatalf("unexpected replacement: %+v", next)
	}
	var status string
	check(t, s.db.QueryRow(ctx, `SELECT state FROM scheduler_approvals WHERE id='staged'`).Scan(&status))
	if status != "invalid" {
		t.Fatalf("staged approval still %s", status)
	}
	check(t, s.Remove(ctx, j.ID))
}

func TestLostOneShotCanBeRemoved(t *testing.T) {
	s, clock := setup(t)
	j := add(t, s, "one-shot", "at 2030-01-01T00:00:00Z")
	take(t, s, "old")
	clock.advance(time.Minute)
	next, err := s.claim(t.Context(), "new", time.Minute)
	check(t, err)
	if next != nil {
		t.Fatal("lost one-shot was retried automatically")
	}
	check(t, s.Remove(t.Context(), j.ID))
}

func TestExpiredRecurringClaimWaitsForNextSlot(t *testing.T) {
	s, clock := setup(t)
	ctx := t.Context()
	job := add(t, s, "recurring", "every 1m")
	clock.advance(time.Minute)
	take(t, s, "old")
	clock.advance(90 * time.Second)
	for range 2 {
		c, err := s.claim(ctx, "new", time.Minute)
		check(t, err)
		if c != nil {
			t.Fatalf("replaced lost recurring run before the next slot: %+v", c)
		}
	}
	now, err := s.Get(ctx, job.ID)
	check(t, err)
	if now.NextRunAt == nil || !now.NextRunAt.Equal(clock.now().Add(30*time.Second)) {
		t.Fatalf("next run = %v", now.NextRunAt)
	}
	clock.advance(30 * time.Second)
	take(t, s, "new")
}
