//go:build linux || darwin

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

func TestTypedMutationDispatch(t *testing.T) {
	t.Run("service", func(t *testing.T) {
		f := typedFixture(t)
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
`, strings.Repeat("a", 32), filepath.Join(f.work, "restarted"), strings.Repeat("b", 32), filepath.Join(f.work, "restarted")))
		svc, err := tools.NewServiceManage(tools.ServiceManageConfig{
			GOOS: "linux", Host: f.opts.Host, Authority: f.auth, TrustedPath: []string{filepath.Join(f.home, "bin")},
			SudoArgv: fakeElevation,
			// The fake systemctl is a shell script; its deadlines must not
			// depend on machine load.
			CommandTimeout: 10 * time.Minute, VerifyTimeout: 10 * time.Minute, QueryTimeout: 10 * time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		f.register(t, svc)
		f.model.steps = []step{
			callTool("refuse", svc.Name(), `{"action":"restart","unit":"sshd.service"}`),
			callTool("restart", svc.Name(), `{"action":"restart","unit":"db"}`),
			say("service done"),
		}
		f.run(t, f.agent(t), "restart db")
		wantStatus(t, f, ToolRefused, ToolOK)
		checkTypedApprovals(t, f, svc.Name(), []approval.Tier{approval.Tier1}, 1)
		if out := lastToolResult(t, f.model.requests()[2]); !strings.Contains(out, "verified") {
			t.Fatalf("restart result %s", out)
		}
	})

	for _, drift := range []bool{false, true} {
		t.Run(fmt.Sprintf("package/drift=%t", drift), func(t *testing.T) {
			f := typedFixture(t)
			version := f.write(t, "work/version", "1.2")
			applied := filepath.Join(f.work, "applied")
			f.fakeBinary(t, "apt-get", fmt.Sprintf(`
if [ "$1" = -s ]; then
  v=$(/bin/cat %q)
  printf '1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst jq [1.1] (%%s Debian:13/stable [arm64])\nConf jq (%%s Debian:13/stable [arm64])\n' "$v" "$v"
else
  : > %q
  printf 'fixture package upgraded\n'
fi
`, version, applied))
			f.fakeBinary(t, "dpkg-query", fmt.Sprintf(`printf 'jq\tarm64\t%%s\tii \n' "$(/bin/cat %q)"`, version))
			pkg := tools.NewPackageManage(tools.PackageManageConfig{
				GOOS: "linux", Host: f.opts.Host, TrustedPath: []string{filepath.Join(f.home, "bin")}, SudoArgv: fakeElevation,
			})
			f.register(t, pkg)
			raw := `{"action":"upgrade","manager":"apt","packages":["jq"]}`
			armDrift(t, f, pkg, raw, drift, func() { f.write(t, "work/version", "1.3") })
			f.model.steps = []step{
				callTool("refuse", pkg.Name(), `{"action":"remove","manager":"apt","packages":["apt"]}`),
				callTool("plan", pkg.Name(), `{"action":"plan","manager":"apt","packages":["jq"]}`),
				callTool("upgrade", pkg.Name(), raw),
				say("package done"),
			}
			f.run(t, f.agent(t), "upgrade jq")
			checkPlanOutcome(t, f, pkg.Name(), "apt/jq", "fixture package upgraded", applied, drift, approval.Tier2)
		})

		t.Run(fmt.Sprintf("compose/drift=%t", drift), func(t *testing.T) {
			f := typedFixture(t)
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
			if err != nil {
				t.Fatal(err)
			}
			f.register(t, compose)
			raw := fmt.Sprintf(`{"action":"up","project_dir":%q,"services":["db"]}`, project)
			armDrift(t, f, compose, raw, drift, func() {
				f.write(t, "work/docker-config", fmt.Sprintf(`{"name":"shop","services":{"db":{"image":%q,"command":["changed"]}}}`, image))
			})
			f.model.steps = []step{
				callTool("refuse", compose.Name(), `{"action":"up","project_dir":"/"}`),
				callTool("plan", compose.Name(), fmt.Sprintf(`{"action":"plan","project_dir":%q}`, project)),
				callTool("up", compose.Name(), raw),
				say("compose done"),
			}
			f.run(t, f.agent(t), "update shop")
			// plan asks registries for digests (network.outbound), so it is
			// not a verified read: approved at Tier 1 like the update. Its
			// structured summary does not taint the session, so the stateless
			// update stays at Tier 1.
			checkPlanOutcome(t, f, compose.Name(), "shop/db", "verified running and healthy", applied, drift, approval.Tier1, approval.Tier1)
		})
	}

	t.Run("recovery", func(t *testing.T) {
		f := typedFixture(t)
		root := filepath.Join(f.work, "managed")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		e, err := recovery.New(t.Context(), f.store, recovery.Options{Roots: []string{root}, Policy: f.auth.Policy().Hash})
		if err != nil {
			t.Fatal(err)
		}
		registered, err := tools.NewRecoveryTools(tools.RecoveryToolsConfig{
			Engine: e, Authority: f.auth, Session: tools.RecoverySession{Host: f.opts.Host, Local: true, WorkDir: f.home + "/elsewhere"},
		})
		if err != nil {
			t.Fatal(err)
		}
		tool := registered[0]
		f.register(t, tool)
		file := filepath.Join(root, "deployed.conf")
		var op struct{ ID, Digest string }
		f.model.steps = []step{
			callTool("refuse", tool.Name(), fmt.Sprintf(`{"action":"prepare","changes":[{"action":"create","path":%q,"content":"data"}]}`, filepath.Join(f.home, "outside"))),
			callTool("prepare", tool.Name(), fmt.Sprintf(`{"action":"prepare","changes":[{"action":"create","path":%q,"content":"data"}]}`, file)),
			func(ctx context.Context, req provider.Request, event func(provider.Event)) (provider.Response, error) {
				out := lastToolResult(t, req)
				lines := strings.Split(out, "\n")
				if len(lines) < 4 || json.Unmarshal([]byte(lines[2]), &op) != nil || op.ID == "" || op.Digest == "" {
					t.Fatalf("prepare result %s", out)
				}
				return callTool("apply", tool.Name(), fmt.Sprintf(`{"action":"apply","id":%q,"digest":%q}`, op.ID, op.Digest))(ctx, req, event)
			},
			func(ctx context.Context, req provider.Request, event func(provider.Event)) (provider.Response, error) {
				if data, err := os.ReadFile(file); err != nil || string(data) != "data" {
					t.Fatalf("apply result %q, %v", data, err)
				}
				return callTool("recover", tool.Name(), fmt.Sprintf(`{"action":"recover","id":%q,"digest":%q}`, op.ID, op.Digest))(ctx, req, event)
			},
			say("recovery done"),
		}
		f.run(t, f.agent(t), "deploy and restore")
		wantStatus(t, f, ToolRefused, ToolOK, ToolOK, ToolOK)
		checkTypedApprovals(t, f, tool.Name(), []approval.Tier{approval.Tier1, approval.Tier2}, 1)
		if got := approval.SalientTarget(f.broker.requests()[1].Card); got != tools.OperationLabel(op.Digest) {
			t.Fatalf("recovery confirmation %q", got)
		}
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatalf("recover left its target in place: %v", err)
		}
		if len(f.auth.audited(authority.AuditRecoveryOutcome)) != 2 {
			t.Fatal("missing apply or recover outcome")
		}
	})
}

func typedFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, fixtureConfig{overrides: map[string]string{sp.SettingNetworkAccess: "allow"}})
	f.reg = tools.NewRegistry()
	f.opts.Registry, f.opts.Host, f.opts.Environment = f.reg, "lab-host", "staging"
	f.broker.decide = approveAll
	return f
}

func (f *fixture) fakeBinary(t *testing.T, name, body string) {
	t.Helper()
	path := f.write(t, filepath.Join("bin", name), "#!/bin/sh\n"+body)
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func fakeElevation(_ proc.Tier, argv []string) ([]string, error) {
	i := 1
	if len(argv) >= 3 && argv[1] == "-n" && argv[2] == "--" {
		i = 3
	}
	return argv[i:], nil
}

func armDrift(t *testing.T, f *fixture, tool tools.Tool, raw string, drift bool, change func()) {
	t.Helper()
	if !drift {
		return
	}
	f.broker.decide = func(req approval.Request) approval.Outcome {
		if before, err := tool.(tools.Reviewer).Review(t.Context(), json.RawMessage(raw)); err != nil || before.PlanDigest != req.Card.PlanDigest {
			return approval.Approved // an earlier step's approval
		}
		// A preview from another caller must never substitute its plan for
		// the first caller's approval, even for byte-identical arguments.
		change()
		newCard, err := tool.(tools.Reviewer).Review(t.Context(), json.RawMessage(raw))
		if err != nil || req.Card.PlanDigest == newCard.PlanDigest {
			t.Fatalf("replacement review should describe a different plan: %v", err)
		}
		return approval.Approved
	}
}

// checkPlanOutcome checks the approvals (tiers, the planned mutation's
// last) and the planned mutation's outcome.
func checkPlanOutcome(t *testing.T, f *fixture, name, subject, result, marker string, drift bool, tiers ...approval.Tier) {
	t.Helper()
	status := ToolOK
	if drift {
		status, result = ToolError, "plan changed since it was reviewed"
	}
	wantStatus(t, f, ToolRefused, ToolOK, status)
	checkTypedApprovals(t, f, name, tiers, 1)
	card := f.broker.requests()[len(tiers)-1].Card
	scope := f.auth.minted[len(tiers)-1]
	effects := effectDigest(card.Effects)
	if len(card.PlanDigest) != 64 || scope.EffectDigest != plannedEffectDigest(effects, card.PlanDigest) ||
		len(card.Changes) == 0 || !strings.Contains(card.Changes[0].Subject, subject) {
		t.Fatalf("plan approval did not cover its displayed subject and digest: %+v %+v", card, scope)
	}
	if out := lastToolResult(t, f.model.requests()[3]); !strings.Contains(out, result) {
		t.Fatalf("unexpected outcome: %s", out)
	}
	if _, err := os.Stat(marker); (drift && !os.IsNotExist(err)) || (!drift && err != nil) {
		t.Fatalf("unexpected application state after drift=%t: %v", drift, err)
	}
}

func checkTypedApprovals(t *testing.T, f *fixture, name string, tiers []approval.Tier, refusals int) {
	t.Helper()
	reqs := f.broker.requests()
	if len(reqs) != len(tiers) {
		t.Fatalf("approval requests %d, want %d", len(reqs), len(tiers))
	}
	minted, consumed := f.auth.counts()
	audit := f.auth.audited(authority.AuditApprovalDecided)
	if minted != len(tiers) || len(consumed) != len(tiers) || len(audit) != len(tiers) ||
		len(f.auth.audited(authority.AuditToolDenied)) != refusals {
		t.Fatalf("minted %d, consumed %v, audit %+v", minted, consumed, audit)
	}
	file, err := os.ReadFile(filepath.Join(filepath.Dir(f.store.Path()), "audit.jsonl"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var lifecycle = make(map[string][]string)
	for _, line := range strings.Split(strings.TrimSpace(string(file)), "\n") {
		if line == "" {
			continue
		}
		var event authority.AuditEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		if event.ActionKind == name && event.GrantID != "" {
			lifecycle[event.GrantID] = append(lifecycle[event.GrantID], event.Kind)
		}
	}
	for i, req := range reqs {
		want := authority.AuditGrantMinted + " " + authority.AuditGrantConsumed
		if got := strings.Join(lifecycle[f.auth.grants[i].ID], " "); len(lifecycle) > 0 && got != want {
			t.Fatalf("grant audit sequence = %q, want %q", got, want)
		}
		render := approval.FormatCard(req, approval.FormatOptions{Width: 100})
		if req.Card.Tier != tiers[i] || !strings.Contains(render, "lab-host · staging (unverified)") || !strings.Contains(render, name) ||
			!strings.Contains(render, "Changes:") || !consumed[i] || audit[i].Decision != "approved" || audit[i].Tier != tiers[i].String() ||
			f.auth.grants[i].Digest != req.GrantDigest {
			t.Fatalf("approval %d or grant incorrect:\n%s\n%+v", i, render, audit[i])
		}
		t.Logf("%s\n%s", name, render)
	}
}
