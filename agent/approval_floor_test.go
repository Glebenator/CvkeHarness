//go:build linux || darwin

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

// floorCase is a typed mutation the named profile allows outright. Only
// confined reads and dry runs run on a policy allow alone; each of these
// must be approved once, at its card's tier, with the grant consumed.
type floorCase struct {
	name    string
	profile sp.Profile
	// setup registers the tool over fake binaries and returns the steps
	// before the mutation (zero-prompt reads and dry runs), the mutation's
	// call builder (given the previous tool result) and a check that the
	// mutation took effect.
	setup func(t *testing.T, f *fixture) (tool string, before []string, mutation func(prev string) string, done func() bool)
}

var floorCases = []floorCase{
	{"package_manage remove", sp.ProfileMinimal, func(t *testing.T, f *fixture) (string, []string, func(string) string, func() bool) {
		removed := filepath.Join(f.work, "removed")
		f.fakeBinary(t, "apt-get", fmt.Sprintf(`
if [ "$1" = -s ]; then
  printf '0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\nRemv jq [1.1]\n'
else
  : > %q
  printf 'fixture package removed\n'
fi
`, removed))
		f.fakeBinary(t, "dpkg-query", fmt.Sprintf(`
case "$2" in
  '-f=${Package}'?'${Essential}'?) printf 'jq\tno\nbash\tyes\n' ;;
  *) [ ! -e %q ] || exit 1; printf 'jq\tarm64\t1.1\tii \n' ;;
esac
`, removed))
		pkg := tools.NewPackageManage(tools.PackageManageConfig{
			GOOS: "linux", Host: f.opts.Host, TrustedPath: []string{filepath.Join(f.home, "bin")}, SudoArgv: fakeElevation,
		})
		f.register(t, pkg)
		return pkg.Name(), []string{`{"action":"plan","manager":"apt","packages":["jq"]}`},
			func(string) string { return `{"action":"remove","manager":"apt","packages":["jq"]}` },
			func() bool { return exists(removed) }
	}},
	{"compose_manage up", sp.ProfileLessStrict, func(t *testing.T, f *fixture) (string, []string, func(string) string, func() bool) {
		project := filepath.Join(f.work, "shop")
		f.write(t, "work/shop/compose.yaml", "services: {}\n")
		const image = "nginx@sha256:2222222222222222222222222222222222222222222222222222222222222222"
		config := f.write(t, "work/docker-config", fmt.Sprintf(`{"name":"shop","services":{"db":{"image":%q}}}`, image))
		applied := filepath.Join(f.work, "applied")
		f.fakeBinary(t, "docker", fmt.Sprintf(`
case "$*" in
  "compose "*" config --format json")
    /bin/cat %q ;;
  "compose "*" ps --all --format json")
    [ ! -e %q ] || printf '[{"ID":"database","Service":"db","Image":"%s","State":"running"}]\n' ;;
  "compose "*" up "*)
    : > %q ;;
  "inspect --format {{.Image}} -- database")
    printf 'sha256:%%064d\n' 7 ;;
  "image inspect --format {{json .RepoDigests}} -- sha256:"*)
    printf '["%s"]\n' ;;
  *) exit 90 ;;
esac
`, config, applied, image, applied, image))
		compose, err := tools.NewComposeManage(tools.ComposeManageConfig{
			Host: f.opts.Host, Home: f.home, TrustedPath: []string{filepath.Join(f.home, "bin")}, Authority: f.auth,
		})
		must(t, err)
		f.register(t, compose)
		return compose.Name(), nil,
			func(string) string { return fmt.Sprintf(`{"action":"up","project_dir":%q,"services":["db"]}`, project) },
			func() bool { return exists(applied) }
	}},
	{"service_manage restart", sp.ProfileMinimal, func(t *testing.T, f *fixture) (string, []string, func(string) string, func() bool) {
		restarted := filepath.Join(f.work, "restarted")
		f.fakeBinary(t, "systemctl", fmt.Sprintf(`
case "$1" in
  show)
    invocation=%s
    [ ! -e %q ] || invocation=%s
    printf 'Id=db.service\nNames=db.service\nLoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nUnitFileState=enabled\nInvocationID=%%s\n' "$invocation"
    ;;
  restart) : > %q ;;
  *) exit 90 ;;
esac
`, strings.Repeat("a", 32), restarted, strings.Repeat("b", 32), restarted))
		svc, err := tools.NewServiceManage(tools.ServiceManageConfig{
			GOOS: "linux", Host: f.opts.Host, Authority: f.auth, TrustedPath: []string{filepath.Join(f.home, "bin")},
			SudoArgv: fakeElevation, CommandTimeout: 10 * time.Minute, VerifyTimeout: 10 * time.Minute, QueryTimeout: 10 * time.Minute,
		})
		must(t, err)
		f.register(t, svc)
		return svc.Name(), nil,
			func(string) string { return `{"action":"restart","unit":"db"}` },
			func() bool { return exists(restarted) }
	}},
	{"recovery_manage apply", sp.ProfileMinimal, func(t *testing.T, f *fixture) (string, []string, func(string) string, func() bool) {
		root := filepath.Join(f.work, "managed")
		must(t, os.Mkdir(root, 0o700))
		e, err := recovery.New(t.Context(), f.store, recovery.Options{Roots: []string{root}, Policy: f.auth.Policy().Hash})
		must(t, err)
		registered, err := tools.NewRecoveryTools(tools.RecoveryToolsConfig{
			Engine: e, Authority: f.auth, Session: tools.RecoverySession{Host: f.opts.Host, Local: true, WorkDir: f.home + "/elsewhere"},
		})
		must(t, err)
		f.register(t, registered[0])
		file := filepath.Join(root, "deployed.conf")
		return registered[0].Name(), []string{
				`{"action":"list"}`,
				fmt.Sprintf(`{"action":"prepare","changes":[{"action":"create","path":%q,"content":"data"}]}`, file),
			}, func(prev string) string {
				var op struct{ ID, Digest string }
				for _, line := range strings.Split(prev, "\n") {
					if json.Unmarshal([]byte(line), &op) == nil && op.ID != "" {
						break
					}
				}
				return fmt.Sprintf(`{"action":"apply","id":%q,"digest":%q}`, op.ID, op.Digest)
			}, func() bool { return exists(file) }
	}},
}

func floorFixture(t *testing.T, c floorCase, overrides map[string]string) (*fixture, string, func() bool) {
	t.Helper()
	f := newFixture(t, fixtureConfig{profile: c.profile, overrides: overrides})
	f.reg = tools.NewRegistry()
	f.opts.Registry, f.opts.Host, f.opts.Environment = f.reg, "lab-host", "staging"
	name, before, mutation, done := c.setup(t, f)
	for i, args := range before {
		f.model.steps = append(f.model.steps, callTool(fmt.Sprintf("read%d", i), name, args))
	}
	f.model.steps = append(f.model.steps, func(ctx context.Context, req provider.Request, ev func(provider.Event)) (provider.Response, error) {
		prev := ""
		if len(before) > 0 {
			prev = lastToolResult(t, req)
		}
		args := mutation(prev)
		tool, _ := f.reg.Get(name)
		effects, err := tool.Effects(json.RawMessage(args))
		if err != nil {
			t.Fatalf("effects: %v", err)
		}
		if d := f.auth.Policy().Evaluate(effects).Decision; d != sp.DecisionAllow {
			t.Fatalf("%s decides %s for %s; the regression needs a policy allow", c.profile, d, args)
		}
		return callTool("mutate", name, args)(ctx, req, ev)
	}, say("done"))
	return f, name, done
}

var askChanges = map[string]string{sp.SettingAllowedChanges: sp.AllowedChangesAsk}

// TestPolicyAllowedMutationsNeedApproval: a policy allow is not an
// approval while approval.allowed_changes is ask (pinned here, since minimal
// ships run). Under minimal and less_strict the typed mutations below are
// allowed by the profile, yet each is put to the operator once, runs only
// with a consumed single-use grant, and an unattended run queues it instead
// of running it. Their reads and dry runs (package plan, recovery list and
// prepare) still run with no prompt.
func TestPolicyAllowedMutationsNeedApproval(t *testing.T) {
	for _, c := range floorCases {
		t.Run(c.name+"/attended", func(t *testing.T) {
			f, name, done := floorFixture(t, c, askChanges)
			f.broker.decide = approveAll
			f.run(t, f.agent(t), "do it")
			fin := f.finished()
			for _, ev := range fin[:len(fin)-1] {
				if ev.Status != ToolOK || ev.Decision != string(sp.DecisionAllow) {
					t.Fatalf("read or dry run did not run freely: %+v", ev)
				}
			}
			last := fin[len(fin)-1]
			if last.Status != ToolOK || last.Decision != string(sp.DecisionAsk) {
				t.Fatalf("mutation: %+v", last)
			}
			reqs := f.broker.requests()
			if len(reqs) != 1 || reqs[0].Card.Action != name || approval.EffectiveTier(reqs[0].Card) < approval.Tier1 {
				t.Fatalf("approval requests %+v, want exactly one for %s", reqs, name)
			}
			if !strings.Contains(reqs[0].Reason, "only confined reads and dry runs run without approval") {
				t.Fatalf("reason %q", reqs[0].Reason)
			}
			minted, consumed := f.auth.counts()
			if minted != 1 || !slices.Equal(consumed, []bool{true}) {
				t.Fatalf("grants minted %d consumed %v", minted, consumed)
			}
			if !done() {
				t.Fatal("the approved mutation did not take effect")
			}
		})
		t.Run(c.name+"/unattended", func(t *testing.T) {
			f, _, done := floorFixture(t, c, askChanges)
			f.opts.Broker, f.opts.Unattended = approval.NewDeferredBroker(), true
			f.run(t, f.agent(t), "do it")
			fin := f.finished()
			if last := fin[len(fin)-1]; last.Status != ToolDeferred || last.Decision != string(sp.DecisionAsk) {
				t.Fatalf("unattended mutation not deferred: %+v", last)
			}
			if minted, _ := f.auth.counts(); minted != 0 || done() {
				t.Fatalf("unattended mutation ran (grants minted %d)", minted)
			}
		})
	}
}

// TestVerifiedReadRule pins which allowed calls skip the prompt: only
// read-class effects from a local read-only tool, a declared read-only
// call or a dry-run card.
func TestVerifiedReadRule(t *testing.T) {
	read := []sp.Effect{{Setting: sp.SettingReadCommands}}
	for _, tc := range []struct {
		name    string
		tool    tools.Tool
		effects []sp.Effect
		card    approval.EffectCard
		want    bool
	}{
		{"local read tool", &fakeTool{name: "r", effects: read}, read, approval.EffectCard{}, true},
		{"read effects, undeclared tool", &fakeTool{name: "r", effects: read, notLocalRead: true}, read, approval.EffectCard{}, false},
		{"read effects, dry-run card", &fakeTool{name: "r", effects: read, notLocalRead: true}, read, approval.EffectCard{DryRun: true}, true},
		{"network, dry-run card", &fakeTool{name: "r", notLocalRead: true}, []sp.Effect{{Setting: sp.SettingNetworkAccess}}, approval.EffectCard{DryRun: true}, false},
		{"no effects", &fakeTool{name: "r"}, nil, approval.EffectCard{DryRun: true}, false},
	} {
		if got := verifiedRead(tc.tool, json.RawMessage(`{}`), tc.effects, tc.card); got != tc.want {
			t.Errorf("%s: verifiedRead = %t, want %t", tc.name, got, tc.want)
		}
	}
}

// Item 5: the dispatcher keeps a fleet card's own target (the hosts), never
// verifies it, and a PROD session still forces Tier 2 without lending the
// targets its badge; any other tool's card names the session host.
func TestFleetCardKeepsItsTargets(t *testing.T) {
	f := newFixture(t, fixtureConfig{})
	f.opts.Host, f.opts.Environment, f.opts.TargetVerified = "controller", "staging", true
	a := f.agent(t)
	effects := []sp.Effect{{Setting: sp.SettingRemoteMutation, Target: "web-1"}}
	reviewed := approval.EffectCard{Summary: "apply", Reversibility: approval.Recoverable, Tier: approval.Tier1,
		Target: approval.Target{Host: "fleet web-1 (1 host)", Verified: true}}
	card := a.genericCard(&tools.RecoveryFleetTool{}, "{}", &reviewed, effects)
	if card.Target != (approval.Target{Host: "fleet web-1 (1 host)"}) || card.Tier != approval.Tier1 {
		t.Fatalf("fleet card target %+v tier %v", card.Target, card.Tier)
	}
	other := a.genericCard(&fakeTool{name: "x"}, "{}", &reviewed, effects)
	if other.Target != (approval.Target{Host: "controller", Environment: "staging", Verified: true}) {
		t.Fatalf("other card target %+v", other.Target)
	}
	f.opts.Environment = "production"
	card = f.agent(t).genericCard(&tools.RecoveryFleetTool{}, "{}", &reviewed, effects)
	if card.Target.Environment != "" || card.Target.Verified || card.Tier != approval.Tier2 {
		t.Fatalf("fleet card from a PROD controller: %+v tier %v", card.Target, card.Tier)
	}
}

// I7c: the approval reason of an action whose output would taint a clean
// unattended run says that approving it locks the rest of the run.
func TestTaintLockWarningOnFirstTaintingApproval(t *testing.T) {
	f := newFixture(t, fixtureConfig{})
	f.opts.Unattended = true
	a := f.agent(t)
	if w := a.taintLockWarning("shell:log:/srv/app.log"); !strings.Contains(w, "blocks later file and system changes, network access, remote calls, and scheduling") || !strings.Contains(w, "memory writes may still be stored as untrusted") {
		t.Fatalf("warning = %q", w)
	}
	if w := a.taintLockWarning(""); w != "" {
		t.Fatalf("warning without taint = %q", w)
	}
	a.recordTaint("log_inspect:journal")
	if w := a.taintLockWarning("shell:log:/srv/app.log"); w != "" {
		t.Fatalf("warning in an already tainted run = %q", w)
	}
	attended := newFixture(t, fixtureConfig{})
	if w := attended.agent(t).taintLockWarning("shell:log:/srv/app.log"); w != "" {
		t.Fatalf("warning in an attended run = %q", w)
	}
}
