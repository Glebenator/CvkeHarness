// Tests durable probe breaker limits and model budget accounting.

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
		{"tokens", BreakerLimits{RunsPerHour: 10, TokensPerHour: 512}},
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
				check(t, s.RecordProbe(ctx, c, observe))
				reserved, err := s.ReserveModelBudget(ctx, c, global)
				check(t, err)
				if reserved != min(tc.limits.TokensPerHour, DefaultTokensPerRun) {
					t.Fatalf("reserved %d", reserved)
				}
				check(t, s.complete(ctx, c, execution{status: Succeeded, Result: Result{
					ModelLimits: global, Usage: Usage{InputTokens: 256, OutputTokens: 1, CachedInputTokens: 3},
				}}))
			}
			admit()
			b, err := s.ProbeBreaker(ctx, job, global)
			check(t, err)
			if b.OpenUntil == nil || b.LLMRuns != 1 || b.Tokens != 257 || opened != 1 {
				t.Fatalf("breaker %+v, events %d", b, opened)
			}
			restarted, err := state.Open(s.db.Path())
			check(t, err)
			defer restarted.Close()
			s, err = New(ctx, restarted, clock.now)
			check(t, err)
			for range 2 {
				c := advanceAndClaim()
				check(t, s.RecordProbe(ctx, c, observe))
				_, err := s.ReserveModelBudget(ctx, c, global)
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

func TestModelBudgetReservesRemainingAllowanceAndChargesMissingUsage(t *testing.T) {
	s, clock := setup(t)
	ctx := t.Context()
	job := add(t, s, "budget", "every 1m")
	limits := BreakerLimits{TokensPerHour: 3 * MinModelBudget, TokensPerRun: 2 * MinModelBudget}
	clock.advance(time.Minute)
	c := take(t, s, "first")
	budget, err := s.ReserveModelBudget(ctx, c, limits)
	check(t, err)
	if budget != 2*MinModelBudget {
		t.Fatalf("initial budget = %d", budget)
	}
	check(t, s.complete(ctx, c, execution{status: Succeeded}))
	clock.advance(time.Minute)
	c = take(t, s, "second")
	budget, err = s.ReserveModelBudget(ctx, c, limits)
	check(t, err)
	if budget != MinModelBudget {
		t.Fatalf("remaining budget = %d", budget)
	}
	check(t, s.complete(ctx, c, execution{status: Succeeded}))
	clock.advance(time.Minute)
	c = take(t, s, "third")
	budget, err = s.ReserveModelBudget(ctx, c, limits)
	if budget != 0 || !IsRunRefusal(err) {
		t.Fatalf("spent budget = %d, %v", budget, err)
	}
	b, err := s.ProbeBreaker(ctx, job, limits)
	check(t, err)
	if b.Tokens != limits.TokensPerHour || b.OpenUntil == nil {
		t.Fatalf("breaker = %+v", b)
	}
}
