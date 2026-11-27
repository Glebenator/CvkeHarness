//go:build linux || darwin

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

// cronFixture registers system_cron_manage over a fake crontab (on an
// injected trusted PATH, backed by a file in the temp home) as the only
// tool, under profile and sandbox mode.
func cronFixture(t *testing.T, profile sp.Profile, mode config.SandboxMode, initial string) (*fixture, string, string) {
	t.Helper()
	f := newFixture(t, fixtureConfig{profile: profile, mode: mode})
	f.reg = tools.NewRegistry()
	f.opts.Registry, f.opts.Host = f.reg, "lab-host"
	store, calls := filepath.Join(f.home, "crontab.txt"), filepath.Join(f.home, "crontab.calls")
	if initial != "" {
		f.write(t, "crontab.txt", initial)
	}
	f.fakeBinary(t, "crontab", fmt.Sprintf(`
printf '%%s\n' "$*" >> %[2]q
case "${1:-}" in
  -l) [ -f %[1]q ] || { echo "crontab: no crontab for test" >&2; exit 1; }; /bin/cat %[1]q ;;
  -) /bin/cat > %[1]q ;;
  *) exit 2 ;;
esac
`, store, calls))
	cron, err := tools.NewSystemCronManage(tools.SystemCronConfig{Authority: f.auth, Home: f.home, WorkDir: f.work, Host: f.opts.Host,
		TrustedPath: []string{filepath.Join(f.home, "bin")}, Mode: mode, Timeout: fakeCrontabTimeout})
	must(t, err)
	f.register(t, cron)
	return f, store, calls
}

func readOrEmpty(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return ""
	}
	must(t, err)
	return string(b)
}

// C2 probes through the real dispatcher: the policy allows these calls
// outright, the tool's approval floor still asks, and only an approved call
// with a consumed grant changes the crontab.
func TestSystemCronDispatchApprovalFloor(t *testing.T) {
	const name = tools.SystemCronManageName
	t.Run("minimal add", func(t *testing.T) {
		f, store, _ := cronFixture(t, sp.ProfileMinimal, config.SandboxPreferred, "")
		raw := `{"action":"add","name":"wipe-data","schedule":"* * * * *","command":"rm -rf /srv/data"}`
		f.model.steps = []step{callTool("rejected", name, raw), callTool("approved", name, raw), say("done")}
		answers := []approval.Outcome{approval.Rejected, approval.Approved}
		f.broker.decide = func(approval.Request) approval.Outcome {
			out := answers[0]
			answers = answers[1:]
			return out
		}
		f.run(t, f.agent(t), "schedule it")
		wantStatus(t, f, ToolRejected, ToolOK)
		reqs := f.broker.requests()
		if len(reqs) != 2 || approval.EffectiveTier(reqs[0].Card) != approval.Tier2 || reqs[0].Card.PlanDigest == "" {
			t.Fatalf("approval requests %+v", reqs)
		}
		if ev := f.finished(); ev[0].Decision != string(sp.DecisionAsk) {
			t.Fatalf("decision %q, want ask", ev[0].Decision)
		}
		minted, consumed := f.auth.counts()
		if minted != 1 || !slices.Equal(consumed, []bool{true}) {
			t.Fatalf("grants minted %d consumed %v", minted, consumed)
		}
		if !strings.Contains(readOrEmpty(t, store), "* * * * * rm -rf /srv/data") {
			t.Fatalf("approved add not installed: %q", readOrEmpty(t, store))
		}
	})
	t.Run("less_strict remove", func(t *testing.T) {
		initial := "0 1 * * * echo keep\n# cvkeharness:v2 begin id=aaaaaaaaaaaa name=old-job\n*/5 * * * * echo old\n# cvkeharness:v2 end id=aaaaaaaaaaaa\n"
		f, store, _ := cronFixture(t, sp.ProfileLessStrict, config.SandboxPreferred, initial)
		f.model.steps = []step{callTool("remove", name, `{"action":"remove","id":"aaaaaaaaaaaa"}`), say("done")}
		f.run(t, f.agent(t), "remove it")
		wantStatus(t, f, ToolRejected)
		if reqs := f.broker.requests(); len(reqs) != 1 || approval.EffectiveTier(reqs[0].Card) != approval.Tier2 {
			t.Fatalf("approval requests %+v", reqs)
		}
		if readOrEmpty(t, store) != initial {
			t.Fatal("a rejected remove changed the crontab")
		}
	})
	t.Run("recursion refused before approval", func(t *testing.T) {
		f, _, calls := cronFixture(t, sp.ProfileMinimal, config.SandboxPreferred, "")
		f.model.steps = []step{
			callTool("run-now", name, `{"action":"add","name":"loop-job","schedule":"@hourly","command":"cvkeharness jobs run-now nightly"}`),
			callTool("sh", name, `{"action":"add","name":"loop-job","schedule":"@hourly","command":"sh -c 'cvkeharness run check'"}`),
			say("done"),
		}
		f.run(t, f.agent(t), "schedule the harness")
		wantStatus(t, f, ToolRefused, ToolRefused)
		if len(f.broker.requests()) != 0 || readOrEmpty(t, calls) != "" {
			t.Fatalf("refused calls asked %d times / ran crontab %q", len(f.broker.requests()), readOrEmpty(t, calls))
		}
	})
	t.Run("list with the sandbox required", func(t *testing.T) {
		f, _, calls := cronFixture(t, sp.ProfileMinimal, config.SandboxRequired, "0 1 * * * echo keep\n")
		f.broker.decide = approveAll
		f.model.steps = []step{callTool("list", name, `{"action":"list","include_unmanaged":true}`), say("done")}
		f.run(t, f.agent(t), "list")
		wantStatus(t, f, ToolRefused)
		if len(f.broker.requests()) != 0 || readOrEmpty(t, calls) != "" {
			t.Fatal("crontab ran unconfined with the sandbox required")
		}
	})
	t.Run("list with the sandbox preferred", func(t *testing.T) {
		f, _, _ := cronFixture(t, sp.ProfileMinimal, config.SandboxPreferred, "0 1 * * * echo third-party\n")
		f.broker.decide = approveAll
		f.model.steps = []step{callTool("list", name, `{"action":"list","include_unmanaged":true}`), say("done")}
		a := f.agent(t)
		f.run(t, a, "list")
		wantStatus(t, f, ToolOK)
		if len(f.broker.requests()) != 1 {
			t.Fatal("an unconfined crontab read ran without approval")
		}
		out := lastToolResult(t, f.model.requests()[1])
		if !strings.Contains(out, `taint="system_cron_manage:crontab"`) || !strings.Contains(out, "third-party") {
			t.Fatalf("unmanaged lines not delimited as tainted:\n%s", out)
		}
		if len(a.Taint()) != 1 {
			t.Fatalf("session taint %+v", a.Taint())
		}
	})
}
