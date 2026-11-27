// Tests that a resumed run replays its journaled actions strictly in order and never repeats one.

package scheduler

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/provider"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

type rawTool struct{ countedTool }

func (rawTool) Name() string { return "fake_raw" }
func (rawTool) Effects(json.RawMessage) ([]sp.Effect, error) {
	return []sp.Effect{{Setting: sp.SettingRawDeviceAccess, Target: "/dev/fixture"}}, nil
}

type scriptedCall struct{ tool, args string }

func scriptedAttempt(t *testing.T, s *Store, owner string, auth authority.Authority, reg *tools.Registry, calls ...scriptedCall) error {
	t.Helper()
	c := take(t, s, owner)
	broker, bound := s.NewBroker(c, auth)
	p := &scriptedModel{}
	for i, call := range calls {
		p.calls = append(p.calls, provider.ToolCall{ID: fmt.Sprint(i), Name: call.tool, Arguments: json.RawMessage(call.args)})
	}
	a, err := agent.New(agent.Options{Model: provider.Model{Provider: p, ID: "scripted"}, Registry: reg, Broker: broker,
		Authority: bound, ResumeApproval: broker.Resume, Unattended: true, Now: s.now})
	check(t, err)
	defer a.Close()
	out, err := a.Run(t.Context(), c.Job.Prompt)
	status, code := Succeeded, ErrorCode("")
	var refusal runRefusal
	if errors.As(err, &refusal) {
		status, code = Failed, refusal.code
	} else if err != nil {
		status = Failed
	}
	check(t, s.complete(t.Context(), c, execution{status: status, code: code, Result: Result{Summary: out.Text,
		Usage: Usage{Steps: out.Steps, ToolCalls: out.ToolCalls}}}))
	return err
}

func dirOps(ops ...string) []scriptedCall {
	var out []scriptedCall
	for _, op := range ops {
		out = append(out, scriptedCall{"fake_write", `{"op":"` + op + `"}`})
	}
	return out
}

func TestReplayThatSkipsOrReordersJournaledActionsFailsClosed(t *testing.T) {
	for name, replay := range map[string][]string{
		"omitted earlier call":   {"rmdir", "mkdir"},
		"reordered earlier call": {"mkdir", "mkdir", "rmdir"},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := setup(t)
			auth := testAuthority(t, s, sp.ProfileReasonable)
			job := add(t, s, "mkdir twice", "at 2030-01-01T00:00:00Z")
			dir := filepath.Join(t.TempDir(), "A")
			executions := 0
			reg := tools.NewRegistry()
			check(t, reg.Register(dirTool{countedTool{executions: &executions}, dir}))
			for i := range 3 {
				if err := scriptedAttempt(t, s, fmt.Sprintf("worker:1:%d", i), auth, reg, dirOps("mkdir", "rmdir", "mkdir")...); !errors.Is(err, agent.ErrApprovalDeferred) {
					t.Fatalf("attempt %d: %v", i, err)
				}
				check(t, s.Decide(t.Context(), onlyPending(t, s, auth), yes, auth))
			}
			if executions != 2 {
				t.Fatalf("setup executed %d actions, want 2", executions)
			}
			err := scriptedAttempt(t, s, "worker:1:divergent", auth, reg, dirOps(replay...)...)
			var refusal runRefusal
			if !errors.As(err, &refusal) || refusal.code != CodeActionReplay {
				t.Fatalf("divergent replay = %v, run %+v", err, last(t, s, job.ID))
			}
			if executions != 2 {
				t.Fatalf("divergent replay executed %d actions, want 2", executions)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("A after a refused replay: %v", err)
			}
			if r := last(t, s, job.ID); r.Status == Succeeded || r.ErrorCode != CodeActionReplay {
				t.Fatalf("run = %+v", r)
			}
			var consumed int
			check(t, s.db.QueryRow(t.Context(), `SELECT sum(consumed) FROM authority_grants`).Scan(&consumed))
			if consumed != 2 {
				t.Fatalf("consumed grants = %d, want 2 (the third approval must stay unused)", consumed)
			}
		})
	}
}

func TestSilentChangesAreJournaledAcrossApprovalReplay(t *testing.T) {
	s, _ := setup(t)
	auth := testAuthority(t, s, sp.ProfileMinimal)
	job := add(t, s, "silent then raw", "at 2030-01-01T00:00:00Z")
	writes, raws := 0, 0
	reg := tools.NewRegistry()
	check(t, reg.Register(countedTool{executions: &writes}))
	check(t, reg.Register(rawTool{countedTool{executions: &raws}}))
	calls := []scriptedCall{{"fake_write", `{"value":"x"}`}, {"fake_raw", `{}`}}
	if err := scriptedAttempt(t, s, "worker:1:first", auth, reg, calls...); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatalf("first attempt: %v", err)
	}
	if writes != 1 || raws != 0 {
		t.Fatalf("first attempt ran writes=%d raws=%d", writes, raws)
	}
	tier2 := approval.Decision{Outcome: approval.Approved, Tier: approval.Tier2, Channel: "test"}
	check(t, s.Decide(t.Context(), onlyPending(t, s, auth), tier2, auth))
	check(t, scriptedAttempt(t, s, "worker:1:replay", auth, reg, calls...))
	if r := last(t, s, job.ID); r.Status != Succeeded || writes != 1 || raws != 1 {
		t.Fatalf("replay = %+v, writes=%d raws=%d (the silent change must not repeat)", r, writes, raws)
	}
	s2, _ := setup(t)
	auth2 := testAuthority(t, s2, sp.ProfileMinimal)
	add(t, s2, "silent then raw", "at 2030-01-01T00:00:00Z")
	writes, raws = 0, 0
	if err := scriptedAttempt(t, s2, "worker:2:first", auth2, reg, calls...); !errors.Is(err, agent.ErrApprovalDeferred) {
		t.Fatalf("first attempt: %v", err)
	}
	check(t, s2.Decide(t.Context(), onlyPending(t, s2, auth2), tier2, auth2))
	err := scriptedAttempt(t, s2, "worker:2:skip", auth2, reg, calls[1])
	var refusal runRefusal
	if !errors.As(err, &refusal) || refusal.code != CodeActionReplay || raws != 0 {
		t.Fatalf("a replay that skipped the silent change = %v, raws=%d", err, raws)
	}
}
