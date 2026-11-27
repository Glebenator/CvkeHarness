package tui

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/recovery"
)

// countingBackend counts Poll calls and returns a snapshot naming itself.
type countingBackend struct {
	note  string
	polls atomic.Int32
}

func (c *countingBackend) Poll(context.Context) (JobsSnapshot, error) {
	c.polls.Add(1)
	return JobsSnapshot{DaemonRunning: true, RecoveryNote: c.note}, nil
}
func (*countingBackend) SetEnabled(context.Context, string, bool) error { return nil }
func (*countingBackend) RunNow(context.Context, string) (string, error) { return "", nil }
func (*countingBackend) DecideApproval(context.Context, string, approval.Decision) error {
	return nil
}
func (*countingBackend) InspectRecovery(context.Context, string) (recovery.Operation, error) {
	return recovery.Operation{}, nil
}
func (*countingBackend) RecoverOperation(context.Context, recovery.Operation, approval.Decision) (recovery.Operation, string, error) {
	return recovery.Operation{}, "", nil
}

// TestJobsPollLoopOneReadAndSupersededBackends is Q5: one read in flight,
// results from a replaced backend are dropped, and a backend attached
// after start (first-run onboarding) starts its own loop while the old
// loop's ticks die out.
func TestJobsPollLoopOneReadAndSupersededBackends(t *testing.T) {
	v := NewJobsView(JobsOptions{PollInterval: time.Hour})
	if v.Init() != nil {
		t.Fatal("a view without a backend must not start a loop")
	}
	b1 := &countingBackend{note: "first"}
	v.SetBackend(b1, approval.Target{})
	_, start := v.Update(SessionChangedMsg{})
	if start == nil {
		t.Fatal("attaching a backend did not start polling")
	}
	read1 := v.pollCmd()
	if read1 == nil {
		// The loop's own read is outstanding: a second read must wait.
		if !v.inFlight || !v.pollAgain {
			t.Fatalf("overlapping read not deferred: inFlight=%v pollAgain=%v", v.inFlight, v.pollAgain)
		}
	} else {
		t.Fatal("a second read started while one was in flight")
	}
	// Run the outstanding first-backend read only after the backend changed.
	first := v.pollCmdFor(b1, v.gen)
	b2 := &countingBackend{note: "second"}
	v.SetBackend(b2, approval.Target{})
	staleGen := v.gen - 1
	// The first message after the switch starts the new loop.
	_, cmd := v.Update(first())
	if v.loaded || v.snap.RecoveryNote == "first" {
		t.Fatalf("result of a superseded backend was applied: %+v", v.snap)
	}
	if _, cmd := v.Update(jobsPollTickMsg{gen: staleGen}); cmd != nil {
		t.Fatal("tick of the old loop kept running")
	}
	msg := firstPollResult(t, cmd)
	v.Update(msg)
	if !v.loaded || v.snap.RecoveryNote != "second" || b2.polls.Load() != 1 {
		t.Fatalf("new backend not polled: loaded=%v note=%q polls=%d", v.loaded, v.snap.RecoveryNote, b2.polls.Load())
	}
	if _, cmd := v.Update(jobsPollTickMsg{gen: v.gen}); cmd == nil {
		t.Fatal("tick of the current loop did not re-arm")
	}
}

// pollCmdFor builds a read of b tagged with gen (as pollCmd would have).
func (v *JobsView) pollCmdFor(b JobsBackend, gen uint64) tea.Cmd {
	return func() tea.Msg { s, err := b.Poll(context.Background()); return jobsPollResultMsg{s, err, gen} }
}

// firstPollResult runs cmd (a batch of a poll and a long tick) and returns
// the poll's result without waiting for the tick.
func firstPollResult(t *testing.T, cmd tea.Cmd) tea.Msg {
	t.Helper()
	ch := make(chan tea.Msg, 8)
	var run func(tea.Cmd)
	run = func(c tea.Cmd) {
		if c == nil {
			return
		}
		go func() {
			m := c()
			if b, ok := m.(tea.BatchMsg); ok {
				for _, sub := range b {
					run(sub)
				}
				return
			}
			ch <- m
		}()
	}
	run(cmd)
	for {
		select {
		case m := <-ch:
			if r, ok := m.(jobsPollResultMsg); ok {
				return r
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no poll result")
			return nil
		}
	}
}
