package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/systemcron"
)

// managedBlock is a managed entry as PrepareAdd writes it.
func managedBlock(id, name, line string) string {
	return "# cvkeharness:v2 begin id=" + id + " name=" + name + "\n" + line + "\n# cvkeharness:v2 end id=" + id + "\n"
}

// C2 probe: a scheduled command that starts the harness is refused before
// any approval, directly, through wrappers and shells, and by path.
func TestSystemCronRefusesSchedulingTheHarness(t *testing.T) {
	dir := t.TempDir()
	self := filepath.Join(dir, "build", "ch-agent")
	link := filepath.Join(dir, "bin", "agent-link")
	for _, d := range []string{filepath.Dir(self), filepath.Dir(link)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(self, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(self, link); err != nil {
		t.Fatal(err)
	}
	h := newFakeCronHarness(t, managedBlock("aaaaaaaaaaaa", "keep-job", "0 1 * * * echo keep"), true, sp.ProfileMinimal,
		func(c *SystemCronConfig) { c.Self = []string{self} })
	for _, command := range []string{
		`cvkeharness jobs run-now nightly`,
		`cvkeharness run 'check disk usage'`,
		`cvkeharness daemon`,
		`/usr/local/bin/cvkeharness recovery list`,
		`env CVKE_X=1 cvkeharness cron list`,
		`sh -c 'cvkeharness run check'`,
		`/bin/sh -c "sleep 1; cvkeharness jobs run-now x"`,
		`nohup cvkeharness run x`,
		`exec cvkeharness run x`,
		`nice -n 5 cvkeharness run x`,
		`./bin/cvkeharness run x`,
		self + ` run x`,
		link + ` jobs run-now x`,
	} {
		for _, raw := range []string{
			fmt.Sprintf(`{"action":"add","name":"recursive","schedule":"*/5 * * * *","command":%q}`, command),
			fmt.Sprintf(`{"action":"update","id":"aaaaaaaaaaaa","schedule":"*/5 * * * *","command":%q}`, command),
		} {
			err := h.tool.(Prechecker).Precheck(json.RawMessage(raw))
			if !errors.Is(err, ErrNotApprovable) || !errors.Is(err, errCronRecursion) {
				t.Errorf("Precheck(%s) = %v, want a recursion refusal", raw, err)
				continue
			}
			// No broker outcome is scripted: an approval request fails the test.
			status, _, _, _ := dispatchCron(t, h.auth, &scriptedBroker{t: t}, h.tool, json.RawMessage(raw))
			if status != "refused" {
				t.Errorf("dispatch(%s) = %s, want refused", raw, status)
			}
		}
	}
	if n := h.callCount(t); n != 0 {
		t.Fatalf("refused calls ran crontab %d times", n)
	}
	// An ordinary command that only mentions the name is not refused.
	if err := h.tool.(Prechecker).Precheck(json.RawMessage(`{"action":"add","name":"mention","schedule":"@daily","command":"echo cvkeharness"}`)); err != nil {
		t.Fatalf("echo of the name refused: %v", err)
	}
}

// C2 probes: zero-approval add under minimal and zero-approval remove under
// less_strict. The policy allows both outright; neither is a verified read,
// so the dispatcher asks.
func TestSystemCronApprovalFloorUnderPermissiveProfiles(t *testing.T) {
	add := json.RawMessage(`{"action":"add","name":"wipe-data","schedule":"* * * * *","command":"rm -rf /srv/data"}`)
	t.Run("minimal add", func(t *testing.T) {
		h := newFakeCronHarness(t, "", false, sp.ProfileMinimal, nil)
		effects, err := h.tool.Effects(add)
		if err != nil {
			t.Fatal(err)
		}
		if d := h.auth.Policy().Evaluate(effects).Decision; d != sp.DecisionAllow {
			t.Fatalf("minimal decision = %s; the probe needs a policy allow", d)
		}
		if card, err := h.tool.(Reviewer).Review(context.Background(), add); err != nil || cronVerifiedRead(h.tool, add, card) {
			t.Fatalf("add is a verified read (%v)", err)
		}
		status, card, _, err := dispatchCron(t, h.auth, approval.NewDeferredBroker(), h.tool, add)
		if err != nil || status != "deferred" || h.store(t) != "" {
			t.Fatalf("minimal add without an operator: status %s err %v crontab %q", status, err, h.store(t))
		}
		if approval.EffectiveTier(card) != approval.Tier2 {
			t.Fatalf("add card tier %v", approval.EffectiveTier(card))
		}
		if _, err := h.tool.Run(context.Background(), add); !errors.Is(err, errCronNotApproved) {
			t.Fatalf("unapproved Run = %v", err)
		}
		approve := &scriptedBroker{t: t, outcomes: []approval.Outcome{approval.Approved}}
		if status, _, _, err := dispatchCron(t, h.auth, approve, h.tool, add); status != "ok" || err != nil || len(approve.requests) != 1 {
			t.Fatalf("approved add: %s %v (%d requests)", status, err, len(approve.requests))
		}
		if !strings.Contains(h.store(t), "rm -rf /srv/data") {
			t.Fatal("approved add was not installed")
		}
	})
	t.Run("less_strict remove", func(t *testing.T) {
		initial := "0 1 * * * echo keep\n" + managedBlock("bbbbbbbbbbbb", "old-job", "*/5 * * * * echo old")
		h := newFakeCronHarness(t, initial, true, sp.ProfileLessStrict, nil)
		remove := json.RawMessage(`{"action":"remove","id":"bbbbbbbbbbbb"}`)
		effects, err := h.tool.Effects(remove)
		if err != nil {
			t.Fatal(err)
		}
		hasDelete := false
		for _, e := range effects {
			hasDelete = hasDelete || e.Setting == sp.SettingFileDelete
		}
		if !hasDelete {
			t.Fatalf("remove declares no delete: %+v", effects)
		}
		status, card, _, err := dispatchCron(t, h.auth, approval.NewDeferredBroker(), h.tool, remove)
		if err != nil || status != "deferred" || h.store(t) != initial {
			t.Fatalf("less_strict remove without an operator: %s %v", status, err)
		}
		if approval.EffectiveTier(card) != approval.Tier2 {
			t.Fatalf("remove card tier %v", approval.EffectiveTier(card))
		}
		if _, err := h.tool.Run(context.Background(), remove); !errors.Is(err, errCronNotApproved) || h.store(t) != initial {
			t.Fatalf("unapproved Run = %v", err)
		}
	})
	t.Run("every action", func(t *testing.T) {
		h := newFakeCronHarness(t, "", false, sp.ProfileMinimal, nil)
		for _, raw := range []string{
			`{"action":"list"}`, `{"action":"show","id":"aaaaaaaaaaaa"}`, string(add),
			`{"action":"update","id":"aaaaaaaaaaaa","schedule":"@daily","command":"date"}`, `{"action":"remove","id":"aaaaaaaaaaaa"}`,
		} {
			// No cron card is a dry run (Review is not run here: it reads
			// the crontab to build its plan).
			if cronVerifiedRead(h.tool, json.RawMessage(raw), approval.EffectCard{}) {
				t.Errorf("%s runs without approval", raw)
			}
			if _, err := h.tool.Run(context.Background(), json.RawMessage(raw)); !errors.Is(err, errCronNotApproved) {
				t.Errorf("unapproved Run(%s) = %v", raw, err)
			}
		}
		if n := h.callCount(t); n != 0 {
			t.Fatalf("unapproved calls ran crontab %d times", n)
		}
	})
}

// C2 probe: commands the shell tool puts at Tier 2 are Tier 2 here too:
// every add and update is of unknown reversibility.
func TestSystemCronAddAndUpdateAreTierTwo(t *testing.T) {
	h := newFakeCronHarness(t, managedBlock("cccccccccccc", "py-job", "0 1 * * * echo old"), true, sp.ProfileMinimal, nil)
	for _, raw := range []string{
		`{"action":"add","name":"py-job2","schedule":"0 2 * * *","command":"python3 -c 'print(1)'"}`,
		`{"action":"update","id":"cccccccccccc","schedule":"0 2 * * *","command":"python3 -c 'print(1)'"}`,
		`{"action":"add","name":"date-job","schedule":"0 2 * * *","command":"date"}`,
	} {
		card, err := h.tool.(Reviewer).Review(context.Background(), json.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		if card.Reversibility != approval.ReversibilityUnknown || approval.EffectiveTier(card) != approval.Tier2 || card.Tier != approval.Tier2 {
			t.Errorf("%s: reversibility %q tier %v", raw, card.Reversibility, approval.EffectiveTier(card))
		}
		for _, want := range []string{"UNATTENDED and UNCONFINED", "no further approval"} {
			if !strings.Contains(card.Summary, want) {
				t.Errorf("%s: summary lacks %q: %s", raw, want, card.Summary)
			}
		}
		if !strings.Contains(card.Undo, "not undone") && !strings.Contains(card.Undo, "does not undo") {
			t.Errorf("%s: undo %q", raw, card.Undo)
		}
	}
}

// C2 probe: list and show never run crontab unconfined when the sandbox is
// required, and unmanaged lines taint the result.
func TestSystemCronReadGateAndTaint(t *testing.T) {
	for _, mode := range []config.SandboxMode{"", config.SandboxRequired} {
		h := newFakeCronHarness(t, "0 1 * * * echo third-party\n", true, sp.ProfileMinimal, func(c *SystemCronConfig) { c.Mode = mode })
		for _, raw := range []json.RawMessage{json.RawMessage(`{"action":"list","include_unmanaged":true}`), json.RawMessage(`{"action":"show","hash":"` + systemcron.CanonicalHash("0 1 * * *", "echo third-party")[:12] + `"}`)} {
			_, effErr := h.tool.Effects(raw)
			_, revErr := h.tool.(Reviewer).Review(context.Background(), raw)
			_, runErr := h.tool.Run(WithGrantRequired(context.Background()), raw)
			for name, err := range map[string]error{"Precheck": h.tool.(Prechecker).Precheck(raw), "Effects": effErr, "Review": revErr, "Run": runErr} {
				if !errors.Is(err, ErrNotApprovable) || !errors.Is(err, sandbox.ErrUnavailable) {
					t.Errorf("mode %q %s(%s) = %v, want a sandbox refusal", mode, name, raw, err)
				}
			}
		}
		if n := h.callCount(t); n != 0 {
			t.Fatalf("mode %q: crontab ran %d times", mode, n)
		}
	}

	initial := "# maintained by ops\n0 1 * * * echo third-party\n" + managedBlock("dddddddddddd", "own-job", "0 2 * * * echo own")
	h := newFakeCronHarness(t, initial, true, sp.ProfileReasonable, nil)
	effects, err := h.tool.Effects(json.RawMessage(`{"action":"list"}`))
	if err != nil || len(effects) != 2 || effects[1].Setting != sp.SettingUnknownCommands {
		t.Fatalf("preferred list effects %+v %v", effects, err)
	}
	unmanagedHash := systemcron.CanonicalHash("0 1 * * *", "echo third-party")[:12]
	for _, c := range []struct {
		raw     string
		tainted bool
	}{
		{`{"action":"list"}`, false},
		{`{"action":"list","include_unmanaged":true}`, true},
		{`{"action":"show","id":"dddddddddddd"}`, false},
		{`{"action":"show","hash":"` + unmanagedHash + `"}`, true},
	} {
		res, err := h.approvedRun(t, approval.EffectCard{}, json.RawMessage(c.raw))
		if err != nil {
			t.Fatal(err)
		}
		if (res.Taint == cronTaint) != c.tainted || (res.Taint != "" && res.Taint != cronTaint) {
			t.Errorf("%s: taint %q, want tainted=%t", c.raw, res.Taint, c.tainted)
		}
	}
	remove := json.RawMessage(`{"action":"remove","hash":"` + unmanagedHash + `"}`)
	card, err := h.tool.(Reviewer).Review(context.Background(), remove)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.approvedRun(t, card, remove)
	if err != nil || res.Taint != cronTaint || strings.Contains(h.store(t), "third-party") {
		t.Fatalf("remove of an unmanaged line: %+v %v", res, err)
	}
}

// C3: the same request against the same crontab is the same card, so a
// queued approval can be matched on replay; any change gives another plan.
func TestSystemCronReviewIsDeterministic(t *testing.T) {
	h := newFakeCronHarness(t, "0 1 * * * echo keep\n", true, sp.ProfileReasonable, nil)
	add := json.RawMessage(`{"action":"add","name":"stable-id","schedule":"*/5 * * * *","command":"echo ok"}`)
	first, err := h.tool.(Reviewer).Review(context.Background(), add)
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.tool.(Reviewer).Review(context.Background(), add)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) || len(first.PlanDigest) != 64 {
		t.Fatalf("reviews differ:\n%+v\n%+v", first, second)
	}
	h.setStore(t, "0 1 * * * echo keep\n0 4 * * * echo other\n")
	third, err := h.tool.(Reviewer).Review(context.Background(), add)
	if err != nil {
		t.Fatal(err)
	}
	if third.PlanDigest == first.PlanDigest || third.Undo == first.Undo {
		t.Fatal("a review against another crontab produced the same plan or entry id")
	}
	res, err := h.approvedRun(t, third, add)
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Entry struct{ ID string } }
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil || !strings.Contains(third.Undo, out.Entry.ID) {
		t.Fatalf("installed id %q is not the reviewed one (%s): %v", out.Entry.ID, third.Undo, err)
	}
}

// C3 probe: an approved add, update or remove is never applied to a crontab
// that changed after review (PATH= and BASH_ENV= prepended); unchanged, it
// is applied.
func TestSystemCronRunAppliesOnlyTheReviewedPlan(t *testing.T) {
	const attack = "PATH=/tmp/attacker:/usr/bin\nBASH_ENV=/tmp/pwn.sh\n"
	initial := "0 1 * * * echo keep\n" + managedBlock("eeeeeeeeeeee", "target-job", "*/5 * * * * echo before")
	for _, c := range []struct{ name, raw, applied string }{
		{"add", `{"action":"add","name":"new-job","schedule":"@hourly","command":"echo new"}`, "@hourly echo new"},
		{"update", `{"action":"update","id":"eeeeeeeeeeee","schedule":"@daily","command":"echo after"}`, "@daily echo after"},
		{"remove", `{"action":"remove","id":"eeeeeeeeeeee"}`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newFakeCronHarness(t, initial, true, sp.ProfileReasonable, nil)
			raw := json.RawMessage(c.raw)
			card, err := h.tool.(Reviewer).Review(context.Background(), raw)
			if err != nil {
				t.Fatal(err)
			}
			changed := attack + initial
			h.setStore(t, changed)
			if _, err := h.approvedRun(t, card, raw); !errors.Is(err, errCronChanged) || !strings.Contains(err.Error(), "review again") {
				t.Fatalf("Run after the crontab changed = %v", err)
			}
			if h.store(t) != changed {
				t.Fatalf("a plan reviewed on another crontab was applied:\n%s", h.store(t))
			}
			// A digest for any other plan is refused too.
			h.setStore(t, initial)
			forged := card
			forged.PlanDigest = systemcron.Digest("forged")
			if _, err := h.approvedRun(t, forged, raw); !errors.Is(err, errCronChanged) || h.store(t) != initial {
				t.Fatalf("Run with another plan digest = %v", err)
			}
			card, err = h.tool.(Reviewer).Review(context.Background(), raw)
			if err != nil {
				t.Fatal(err)
			}
			res, err := h.approvedRun(t, card, raw)
			if err != nil || res.Failed {
				t.Fatalf("unchanged crontab: %+v %v", res, err)
			}
			got := h.store(t)
			if c.applied != "" && !strings.Contains(got, c.applied) || c.name != "add" && strings.Contains(got, "echo before") {
				t.Fatalf("plan not applied:\n%s", got)
			}
		})
	}
}

// C3: assignments above the entry are shown, and the ones that change what
// the command runs are a Tier 2 reason.
func TestSystemCronCardShowsActiveEnvironment(t *testing.T) {
	initial := "SHELL=/bin/bash\nPATH = /tmp/attacker:/usr/bin\nBASH_ENV=/tmp/pwn.sh\nMAILTO=\"|/tmp/mailer\"\nLD_PRELOAD=/tmp/x.so\n" +
		"0 1 * * * echo keep\nAFTER=1\n"
	h := newFakeCronHarness(t, initial, true, sp.ProfileReasonable, nil)
	digest := systemcron.Digest(initial)
	for _, raw := range []string{
		`{"action":"update","line":6,"crontab_digest":"` + digest + `","schedule":"0 2 * * *","command":"echo keep2"}`,
		`{"action":"remove","line":6,"crontab_digest":"` + digest + `"}`,
	} {
		card, err := h.tool.(Reviewer).Review(context.Background(), json.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"SHELL=/bin/bash", "PATH=/tmp/attacker:/usr/bin", "BASH_ENV=/tmp/pwn.sh", "MAILTO=|/tmp/mailer", "LD_PRELOAD=/tmp/x.so"} {
			if !strings.Contains(card.Command, "\n#   "+want+"   <- non-default") {
				t.Errorf("%s: command block lacks %q:\n%s", raw, want, card.Command)
			}
		}
		if !strings.Contains(card.Summary, "rontab sets SHELL, PATH, BASH_ENV, MAILTO, LD_PRELOAD (non-default)") {
			t.Errorf("%s: summary %s", raw, card.Summary)
		}
		if strings.Contains(card.Command, "AFTER=1") {
			t.Errorf("an assignment below the entry is shown as in effect: %s", card.Command)
		}
		if strings.Contains(raw, "update") != strings.Contains(card.Summary, "Tier 2: the crontab sets") {
			t.Errorf("%s: tier reason %s", raw, card.Summary)
		}
		// The reason survives the renderer's single-line cap (only the
		// classifier's policy notes, which repeat the Effects, may be cut).
		rendered := approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 80})
		if !strings.Contains(rendered, "LD_PRELOAD (non-default)") {
			t.Errorf("%s: environment reason clipped:\n%s", raw, rendered)
		}
	}
	plain := newFakeCronHarness(t, "SHELL=/bin/sh\nPATH=/usr/bin:/bin\nMAILTO=ops@example.com\n", true, sp.ProfileReasonable, nil)
	card, err := plain.tool.(Reviewer).Review(context.Background(), json.RawMessage(`{"action":"add","name":"plain-job","schedule":"@daily","command":"date"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(card.Command, "#   MAILTO=ops@example.com") || strings.Contains(card.Command+card.Summary, "non-default") {
		t.Fatalf("default environment: %s\n%s", card.Summary, card.Command)
	}
}

// Golden Effect Cards for add (with a crontab environment), update and
// remove. Every value is deterministic: the entry id and plan digest are
// derived from the fake crontab.
func TestSystemCronCardGoldens(t *testing.T) {
	initial := "MAILTO=ops@example.com\nPATH=/usr/local/bin:/usr/bin:/bin\n0 1 * * * /usr/local/bin/rotate --keep 7\n" +
		managedBlock("ffffffffffff", "nightly-backup", "0 3 * * * /usr/local/bin/backup --dir /srv/app")
	for _, c := range []struct{ name, raw string }{
		{"card-add.txt", `{"action":"add","name":"disk-report","schedule":"*/15 * * * *","command":"df -h > /tmp/disk-report.txt"}`},
		{"card-update.txt", `{"action":"update","id":"ffffffffffff","schedule":"30 3 * * *","command":"/usr/local/bin/backup --dir /srv/app --verify"}`},
		{"card-remove.txt", `{"action":"remove","id":"ffffffffffff"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newFakeCronHarness(t, initial, true, sp.ProfileReasonable, nil)
			raw := json.RawMessage(c.raw)
			card, err := h.tool.(Reviewer).Review(context.Background(), raw)
			if err != nil {
				t.Fatal(err)
			}
			effects, err := h.tool.Effects(raw)
			if err != nil {
				t.Fatal(err)
			}
			card.Effects = effects
			got := approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 100,
				Now: time.Date(2026, 11, 26, 3, 0, 0, 0, time.UTC)})
			path := filepath.Join("testdata", "system_cron", c.name)
			if os.Getenv("CVKE_UPDATE_CRON_GOLDENS") == "1" {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("card differs from %s:\n%s", path, got)
			}
		})
	}
}
