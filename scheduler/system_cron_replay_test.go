//go:build linux || darwin

package scheduler

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/provider"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

// cronQueue is a fake crontab (a script on an injected trusted PATH, backed
// by a file in a temp home) for queued system_cron_manage runs.
type cronQueue struct {
	home, work, bin, store string
}

func newCronQueue(t *testing.T, initial string) *cronQueue {
	t.Helper()
	dir := t.TempDir()
	q := &cronQueue{home: filepath.Join(dir, "home"), work: filepath.Join(dir, "work"), bin: filepath.Join(dir, "bin"), store: filepath.Join(dir, "crontab.txt")}
	for _, d := range []string{q.home, q.work, q.bin} {
		check(t, os.Mkdir(d, 0o700))
	}
	q.set(t, initial)
	script := fmt.Sprintf(`#!/bin/sh
case "${1:-}" in
  -l) /bin/cat %[1]q ;;
  -) /bin/cat > %[1]q ;;
  *) exit 2 ;;
esac
`, q.store)
	check(t, os.WriteFile(filepath.Join(q.bin, "crontab"), []byte(script), 0o700))
	return q
}

func (q *cronQueue) set(t *testing.T, content string) {
	t.Helper()
	check(t, os.WriteFile(q.store, []byte(content), 0o600))
}

func (q *cronQueue) content(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(q.store)
	check(t, err)
	return string(b)
}

// attempt runs one claimed attempt of a job whose model asks for one
// system_cron_manage call, with a tool built for this attempt (as a fresh
// daemon process would build it: no state survives between attempts).
func (q *cronQueue) attempt(t *testing.T, s *Store, c Claim, auth authority.Authority, args string) error {
	t.Helper()
	broker, bound := s.NewBroker(c, auth)
	tool, err := tools.NewSystemCronManage(tools.SystemCronConfig{Authority: bound, Home: q.home, WorkDir: q.work, Host: "lab-host",
		TrustedPath: []string{q.bin}, Mode: config.SandboxPreferred, Timeout: 3 * time.Minute})
	check(t, err)
	reg := tools.NewRegistry()
	check(t, reg.Register(tool))
	p := &scriptedModel{calls: []provider.ToolCall{{ID: "cron", Name: tool.Name(), Arguments: json.RawMessage(args)}}}
	a, err := agent.New(agent.Options{Model: provider.Model{Provider: p, ID: "scripted"}, Registry: reg, Broker: broker,
		Authority: bound, ResumeApproval: broker.Resume, Unattended: true, Now: s.now, Host: "lab-host"})
	check(t, err)
	defer a.Close()
	out, err := a.Run(t.Context(), c.Job.Prompt)
	status := Succeeded
	if err != nil {
		status = Failed
	}
	check(t, s.complete(t.Context(), c, execution{status: status, Result: Result{Summary: out.Text,
		Usage: Usage{Steps: out.Steps, ToolCalls: out.ToolCalls}}}))
	return err
}

// C3 probes: a queued add, update and remove each resume and apply after a
// Tier 2 approval when the crontab is unchanged; when PATH= and BASH_ENV=
// were prepended after the approval, the run re-defers with a card that
// shows them, and nothing is applied until that new card is approved.
func TestQueuedCrontabChangesResumeOnlyOnTheReviewedCrontab(t *testing.T) {
	const attack = "PATH=/tmp/attacker:/usr/bin\nBASH_ENV=/tmp/pwn.sh\n"
	initial := "0 1 * * * echo keep\n# cvkeharness:v2 begin id=aaaaaaaaaaaa name=target-job\n*/5 * * * * echo before\n# cvkeharness:v2 end id=aaaaaaaaaaaa\n"
	tier2 := approval.Decision{Outcome: approval.Approved, Tier: approval.Tier2, Channel: "test"}
	for _, c := range []struct {
		action, args string
		applied      func(string) bool
	}{
		{"add", `{"action":"add","name":"new-job","schedule":"@hourly","command":"echo new"}`,
			func(s string) bool { return strings.Contains(s, "name=new-job\n@hourly echo new\n") }},
		{"update", `{"action":"update","id":"aaaaaaaaaaaa","schedule":"@daily","command":"echo after"}`,
			func(s string) bool {
				return strings.Contains(s, "@daily echo after") && !strings.Contains(s, "echo before")
			}},
		{"remove", `{"action":"remove","id":"aaaaaaaaaaaa"}`,
			func(s string) bool { return !strings.Contains(s, "target-job") }},
	} {
		for _, changed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/changed=%t", c.action, changed), func(t *testing.T) {
				s, _ := setup(t)
				auth := testAuthority(t, s, sp.ProfileMinimal)
				q := newCronQueue(t, initial)
				job := add(t, s, "cron "+c.action, "at 2030-01-01T00:00:00Z")
				if err := q.attempt(t, s, take(t, s, "worker:1:initial"), auth, c.args); !errors.Is(err, agent.ErrApprovalDeferred) {
					t.Fatalf("initial run did not stop at approval (minimal profile): %v", err)
				}
				if q.content(t) != initial {
					t.Fatal("the crontab changed before approval")
				}
				first := onlyPending(t, s, auth)
				if approval.EffectiveTier(first.Request.Card) != approval.Tier2 || len(first.Request.Card.PlanDigest) != 64 {
					t.Fatalf("queued card %+v", first.Request.Card)
				}
				check(t, s.Decide(t.Context(), first, tier2, auth))
				want := initial
				if changed {
					want = attack + initial
					q.set(t, want)
				}
				err := q.attempt(t, s, take(t, s, "worker:1:replay"), auth, c.args)
				if !changed {
					check(t, err)
					if got := q.content(t); !c.applied(got) {
						t.Fatalf("approved %s was not applied on replay:\n%s", c.action, got)
					}
					if r := last(t, s, job.ID); r.Status != Succeeded {
						t.Fatalf("run = %+v", r)
					}
					return
				}
				if !errors.Is(err, agent.ErrApprovalDeferred) {
					t.Fatalf("replay on a changed crontab did not re-defer: %v", err)
				}
				if got := q.content(t); got != want {
					t.Fatalf("an approval for another crontab was applied:\n%s", got)
				}
				next := onlyPending(t, s, auth)
				if next.Request.GrantDigest == first.Request.GrantDigest || next.Request.Card.PlanDigest == first.Request.Card.PlanDigest ||
					!strings.Contains(next.Request.Card.Command, "BASH_ENV=/tmp/pwn.sh") || !strings.Contains(next.Request.Card.Summary, "BASH_ENV") {
					t.Fatalf("replacement request does not bind or show the changed crontab: %+v", next.Request.Card)
				}
				var consumed int
				check(t, s.db.QueryRow(t.Context(), `SELECT sum(consumed) FROM authority_grants`).Scan(&consumed))
				if consumed != 0 {
					t.Fatalf("the stale grant was consumed %d times", consumed)
				}
				check(t, s.Decide(t.Context(), next, tier2, auth))
				check(t, q.attempt(t, s, take(t, s, "worker:1:fresh"), auth, c.args))
				if got := q.content(t); !c.applied(got) || !strings.HasPrefix(got, attack) {
					t.Fatalf("freshly approved %s not applied:\n%s", c.action, got)
				}
			})
		}
	}
}
