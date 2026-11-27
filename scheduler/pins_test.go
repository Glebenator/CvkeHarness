// Tests pin validation, acknowledgment integrity, and lease release after a policy change.

package scheduler

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/authority"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func pinTestAuthority(t *testing.T, s *Store) authority.Authority {
	t.Helper()
	p, err := sp.Resolve(sp.DefaultSelection())
	check(t, err)
	auth, err := authority.New(t.Context(), s.db, authority.Options{Policy: p})
	check(t, err)
	return auth
}

func TestTamperedJobPinsRefuseBeforePrompt(t *testing.T) {
	for _, tc := range []struct {
		column, text string
		want         PinStatus
		code         ErrorCode
	}{
		{"prompt", "edited prompt", PinsPromptChanged, CodePromptMismatch},
		{"pinned_policy_hash", "edited hash", PinsIntegrityFailed, CodePinIntegrity},
		{"prompt_digest", "edited digest", PinsIntegrityFailed, CodePinIntegrity},
		{"tool_allowlist", `["shell"]`, PinsIntegrityFailed, CodePinIntegrity},
		{"schedule", "every 5m", PinsIntegrityFailed, CodePinIntegrity},
		{"probe_spec", "edited probe", PinsIntegrityFailed, CodePinIntegrity},
	} {
		t.Run(tc.column, func(t *testing.T) {
			s, _ := setup(t)
			ctx := t.Context()
			auth := pinTestAuthority(t, s)
			job, err := s.CreatePinned(ctx, Definitions{Name: "Fixture", Schedule: "at 2000-01-01T00:00:00Z", Prompt: "  exact\n"},
				[]string{"file_read"}, auth)
			check(t, err)
			if job.Prompt != "  exact\n" {
				t.Fatalf("prompt changed to %q", job.Prompt)
			}
			_, err = s.db.Exec(ctx, `UPDATE scheduler_jobs SET `+tc.column+`=? WHERE id=?`, tc.text, job.ID)
			check(t, err)
			claim := take(t, s, "fixture")
			r := execute(ctx, func(_ context.Context, c Claim) (Result, error) {
				status, err := c.Job.CheckPins(ctx, auth)
				check(t, err)
				if status != tc.want {
					t.Fatalf("got %s, want %s", status, tc.want)
				}
				return Result{}, status.Refusal()
			}, claim)
			claim.notify = func(n Notification) {
				raw, err := json.Marshal(n)
				check(t, err)
				var msg map[string]any
				check(t, json.Unmarshal(raw, &msg))
				if msg["job_id"] != job.ID || msg["status"] != "failed" || msg["reason_code"] != string(tc.code) || len(msg) != 5 {
					t.Fatalf("notification = %s", raw)
				}
			}
			check(t, s.complete(ctx, claim, r))
			runs, err := s.Runs(ctx, job.ID, 1)
			check(t, err)
			if len(runs) != 1 || runs[0].Status != Failed || runs[0].ErrorCode != tc.code {
				t.Fatalf("runs = %+v", runs)
			}
		})
	}
}

func TestNotificationRefusesArbitraryStrings(t *testing.T) {
	for _, n := range []Notification{
		{jobID: "model text", status: Failed, reason: CodeExecution},
		{jobID: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", status: "model text", reason: CodeExecution},
		{jobID: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", status: Failed, reason: "model text"},
	} {
		if raw, err := json.Marshal(n); err == nil {
			t.Fatalf("serialized arbitrary data: %s", raw)
		}
	}
}

func TestPolicyAcknowledgmentMAC(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	auth := pinTestAuthority(t, s)
	_, err := s.InitializePolicy(ctx, auth)
	check(t, err)
	_, err = s.db.Exec(ctx, `UPDATE scheduler_policy_ack SET hash='',mac=X''`)
	check(t, err)
	ack, err := s.InitializePolicy(ctx, auth)
	if err != ErrPolicyAckIntegrity {
		t.Fatalf("got %v", err)
	}
	check(t, s.AcknowledgePolicy(ctx, ack, auth))
	ack, err = s.PolicyAck(ctx, auth)
	check(t, err)
	if ack.Hash != auth.Policy().Hash {
		t.Fatalf("got %s", ack.Hash)
	}
	_, err = s.db.Exec(ctx, `DELETE FROM scheduler_policy_ack WHERE id=1`)
	check(t, err)
	if _, err := s.InitializePolicy(ctx, auth); err != ErrPolicyAckIntegrity {
		t.Fatalf("missing initialized record returned %v", err)
	}
}

func TestClaimGuardCancelsAndReleasesActiveLease(t *testing.T) {
	s, _ := setup(t)
	add(t, s, "Fixture", "at 2000-01-01T00:00:00Z")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	started := make(chan struct{})
	checks := 0
	err := s.Serve(ctx, func(ctx context.Context, _ Claim) (Result, error) {
		close(started)
		<-ctx.Done()
		return Result{}, ctx.Err()
	}, WorkerOptions{Slots: 2, Poll: time.Millisecond, BeforeClaim: func(ctx context.Context) error {
		checks++
		if checks > 1 {
			select {
			case <-started:
				return ErrPolicyAckIntegrity
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}})
	if err != ErrPolicyAckIntegrity {
		t.Fatalf("got %v", err)
	}
	status, err := s.Status(t.Context())
	check(t, err)
	if len(status.Owners) != 0 || status.Jobs[0].LastRun.Status != Cancelled {
		t.Fatalf("status = %+v", status)
	}
}

func TestTamperedEnabledAndRecurringPinRefusal(t *testing.T) {
	s, clock := setup(t)
	ctx := t.Context()
	auth := pinTestAuthority(t, s)
	j, err := s.CreatePinned(ctx, Definitions{Name: "recurring", Schedule: "every 1m", Prompt: "Check."}, nil, auth)
	check(t, err)
	check(t, s.SetEnabled(ctx, j.ID, false, auth))
	_, err = s.db.Exec(ctx, "UPDATE scheduler_jobs SET enabled=1 WHERE id=?", j.ID)
	check(t, err)
	var notifications int
	notify := func(n Notification) {
		if n.reason != CodePinIntegrity {
			t.Fatalf("reason = %q", n.reason)
		}
		notifications++
	}
	for range 4 {
		clock.advance(time.Minute)
		c, err := s.claimWithEvents(ctx, "test-owner", time.Minute, notify)
		check(t, err)
		if c == nil {
			continue
		}
		c.pinAuthority = auth
		status, err := c.Job.CheckPins(ctx, auth)
		check(t, err)
		if status != PinsIntegrityFailed {
			t.Fatalf("tampered enabled flag verified: %s", status)
		}
		check(t, s.complete(ctx, *c, execute(ctx, func(context.Context, Claim) (Result, error) {
			return Result{}, status.Refusal()
		}, *c)))
	}
	j, err = s.Get(ctx, j.ID)
	check(t, err)
	if notifications != 1 || j.Enabled || j.State != "paused" || j.PauseReason != CodePinIntegrity || j.PauseFix != "jobs repin "+j.ID {
		t.Fatalf("notifications = %d, job = %+v", notifications, j)
	}
}

func TestAutomaticPauseSignsOtherwiseAuthenticPins(t *testing.T) {
	s, clock := setup(t)
	ctx := t.Context()
	auth := pinTestAuthority(t, s)
	j, err := s.CreatePinned(ctx, Definitions{"recurring", "every 1m", "original prompt"}, nil, auth)
	check(t, err)
	check(t, s.Update(ctx, j.ID, Definitions{j.Name, j.Schedule, "changed prompt"}))
	clock.advance(time.Minute)
	c := take(t, s, "first")
	c.pinAuthority = auth
	status, err := c.Job.CheckPins(ctx, auth)
	check(t, err)
	if status != PinsPromptChanged {
		t.Fatalf("changed prompt: %s", status)
	}
	check(t, s.complete(ctx, c, execute(ctx, func(context.Context, Claim) (Result, error) {
		return Result{}, status.Refusal()
	}, c)))
	paused, err := s.Get(ctx, j.ID)
	check(t, err)
	if paused.Enabled || paused.PauseReason != CodePromptMismatch {
		t.Fatalf("automatic pause = %+v", paused)
	}
	status, err = paused.CheckPins(ctx, auth)
	check(t, err)
	if status != PinsPromptChanged {
		t.Fatalf("pause damaged otherwise authentic pins: %s", status)
	}
	check(t, s.Repin(ctx, paused, nil, auth))
	check(t, s.SetEnabled(ctx, j.ID, true, auth))
	resumed, err := s.Get(ctx, j.ID)
	check(t, err)
	if !resumed.Enabled || resumed.PauseReason != CodeNone {
		t.Fatalf("repin and resume = %+v", resumed)
	}
}
