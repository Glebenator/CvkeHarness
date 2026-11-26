package scheduler

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/state"
)

func TestProbeBreakerDurableRunAndTokenCaps(t *testing.T) {
	for _, tc := range []struct {
		name   string
		limits BreakerLimits
	}{
		{"runs", BreakerLimits{RunsPerHour: 1, TokensPerHour: 10000}},
		{"tokens", BreakerLimits{RunsPerHour: 10, TokensPerHour: 12}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, clock := setup(t)
			ctx := t.Context()
			auth := pinTestAuthority(t, s)
			path, err := filepath.Abs("fixture-executable")
			check(t, err)
			job, err := s.CreatePinnedProbe(ctx, Definitions{Name: "Probe", Schedule: "every 1m", Prompt: "Check health."},
				nil, &ProbeSpec{Argv: []string{path}, Timeout: time.Second, Limits: tc.limits}, auth)
			check(t, err)
			global := BreakerLimits{RunsPerHour: 20, TokensPerHour: 20_000}
			opened := 0
			notify := func(n Notification) {
				raw, err := json.Marshal(n)
				check(t, err)
				if !strings.Contains(string(raw), `"status":"breaker_open","reason_code":"breaker_open"`) {
					t.Fatalf("unexpected notification %s", raw)
				}
				opened++
			}
			advanceAndClaim := func() Claim {
				clock.advance(time.Minute)
				c := take(t, s, "fixture")
				c.notify = notify
				return c
			}
			observe := ProbeResult{Health: ProbeRegexMismatch}
			admit := func() {
				c := advanceAndClaim()
				check(t, s.RecordProbe(ctx, c, observe, global))
				check(t, s.complete(ctx, c, execution{status: Succeeded, Result: Result{
					ProbeLimits: global, Usage: Usage{InputTokens: 8, OutputTokens: 4, CachedInputTokens: 3},
				}}))
			}
			admit()
			b, err := s.ProbeBreaker(ctx, job, global)
			check(t, err)
			if b.OpenUntil == nil || b.LLMRuns != 1 || b.Tokens != 12 || opened != 1 {
				t.Fatalf("breaker %+v, events %d", b, opened)
			}
			// Open the same file through a new store and scheduler.
			restarted, err := state.Open(s.db.Path())
			check(t, err)
			defer restarted.Close()
			s, err = New(ctx, restarted, clock.now)
			check(t, err)
			for range 2 {
				c := advanceAndClaim()
				err := s.RecordProbe(ctx, c, observe, global)
				refusal, ok := err.(runRefusal)
				if !ok || refusal.code != CodeBreakerOpen {
					t.Fatalf("expected breaker refusal, got %v", err)
				}
				check(t, s.complete(ctx, c, execution{status: Failed, code: refusal.code, Result: Result{Summary: err.Error()}}))
			}
			last, err := s.Get(ctx, job.ID)
			check(t, err)
			if last.LastProbe.Health != ProbeRegexMismatch || last.LastRun.ErrorCode != CodeBreakerOpen || opened != 1 {
				t.Fatalf("last job %+v, events %d", last, opened)
			}
			clock.advance(b.OpenUntil.Sub(clock.now()))
			b, err = s.ProbeBreaker(ctx, job, global)
			check(t, err)
			if b.OpenUntil != nil || b.LLMRuns != 0 || b.Tokens != 0 {
				t.Fatalf("breaker did not close: %+v", b)
			}
			admit()
			if opened != 2 {
				t.Fatalf("got %d openings", opened)
			}
		})
	}
}
