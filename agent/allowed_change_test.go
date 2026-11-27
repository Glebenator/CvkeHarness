//go:build linux || darwin

// Tests which policy-allowed changes run without a prompt and which still require approval.

package agent

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

func silentCases() []floorCase {
	var out []floorCase
	for _, c := range floorCases {
		if c.name == "recovery_manage apply" {
			continue
		}
		c.profile = sp.ProfileMinimal
		out = append(out, c)
	}
	return out
}

func wantRanUnapproved(t *testing.T, f *fixture, name string, ev ToolEvent) {
	t.Helper()
	if ev.Status != ToolOK || ev.Decision != string(sp.DecisionAllow) || ev.Unapproved != "ran without approval (minimal profile)" {
		t.Fatalf("change did not run without approval: %+v", ev)
	}
	if reqs := f.broker.requests(); len(reqs) != 0 {
		t.Fatalf("approval requests %+v, want none", reqs)
	}
	if minted, consumed := f.auth.counts(); minted != 0 || len(consumed) != 0 {
		t.Fatalf("grants minted %d consumed %v, want none", minted, consumed)
	}
	audited := f.auth.audited(authority.AuditToolUnapproved)
	if len(audited) != 1 || audited[0].ActionKind != name || audited[0].Reason != allowedChangeReason {
		t.Fatalf("audit events %+v", audited)
	}
}

func TestMinimalRunsAllowedTypedChanges(t *testing.T) {
	for _, c := range silentCases() {
		for _, unattended := range []bool{false, true} {
			mode := "attended"
			if unattended {
				mode = "unattended"
			}
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				f, name, done := floorFixture(t, c, nil)
				if unattended {
					f.opts.Broker, f.opts.Unattended = approval.NewDeferredBroker(), true
				}
				f.run(t, f.agent(t), "do it")
				fin := f.finished()
				wantRanUnapproved(t, f, name, fin[len(fin)-1])
				if !done() {
					t.Fatal("the change did not take effect")
				}
			})
		}
	}
}

func TestMinimalRunsAllowedShellChange(t *testing.T) {
	for _, unattended := range []bool{false, true} {
		f := newFixture(t, fixtureConfig{profile: sp.ProfileMinimal})
		if unattended {
			f.opts.Broker, f.opts.Unattended = approval.NewDeferredBroker(), true
		}
		f.model.steps = []step{callTool("w", tools.ShellActionKind, `{"command":"printf data > note.txt"}`), say("done")}
		f.run(t, f.agent(t), "write it")
		wantStatus(t, f, ToolOK)
		ev := f.finished()[0]
		wantRanUnapproved(t, f, tools.ShellActionKind, ev)
		if ev.Confinement != "unconfined" {
			t.Fatalf("confinement %q", ev.Confinement)
		}
		if got := readOrEmpty(t, filepath.Join(f.work, "note.txt")); got != "data" {
			t.Fatalf("unattended=%t: note.txt = %q", unattended, got)
		}
	}
}

func createTool() reviewedTool {
	card := &approval.EffectCard{Summary: "create a file", Reversibility: approval.Recoverable,
		Changes: []approval.Change{{Kind: approval.ChangeFile, Subject: "./new.txt", Action: "create"}}}
	return reviewedTool{&fakeTool{name: "create", notLocalRead: true, card: card,
		effects: []sp.Effect{{Setting: sp.SettingFileCreate, Target: "./new.txt"}}}}
}

func TestAllowedChangesOverrideOnReasonable(t *testing.T) {
	f := newFixture(t, fixtureConfig{overrides: map[string]string{sp.SettingAllowedChanges: sp.AllowedChangesRun}})
	if f.auth.Policy().Profile != sp.ProfileReasonable || !f.auth.Policy().RunsAllowedChanges() {
		t.Fatalf("policy %s", f.auth.Policy().Summary())
	}
	tool := createTool()
	f.register(t, tool)
	f.model.steps = []step{callTool("c", "create", `{}`), say("done")}
	f.run(t, f.agent(t), "create it")
	wantStatus(t, f, ToolOK)
	if ev := f.finished()[0]; ev.Unapproved != "ran without approval (reasonable + 1 override)" || len(f.broker.requests()) != 0 || tool.runCount() != 1 {
		t.Fatalf("event %+v, requests %d", ev, len(f.broker.requests()))
	}
	if minted, _ := f.auth.counts(); minted != 0 {
		t.Fatalf("grants minted %d", minted)
	}
}

func TestAllowedChangesAskIsUnchanged(t *testing.T) {
	for _, profile := range []sp.Profile{sp.ProfileExtraStrict, sp.ProfileReasonable, sp.ProfileLLMAdvisor, sp.ProfileLessStrict} {
		f := newFixture(t, fixtureConfig{profile: profile})
		f.broker.decide = approveAll
		tool := createTool()
		f.register(t, tool)
		f.model.steps = []step{callTool("c", "create", `{}`), callTool("w", tools.ShellActionKind, `{"command":"printf data >> note.txt"}`), say("done")}
		f.run(t, f.agent(t), "create it")
		for _, ev := range f.finished() {
			if ev.Unapproved != "" || (ev.Status == ToolOK && ev.Decision != string(sp.DecisionAsk)) {
				t.Fatalf("%s: event %+v", profile, ev)
			}
		}
		if tool.runCount() != 1 || len(f.broker.requests()) == 0 || len(f.auth.audited(authority.AuditToolUnapproved)) != 0 {
			t.Fatalf("%s: runs %d requests %d", profile, tool.runCount(), len(f.broker.requests()))
		}
	}
}

func TestAllowedChangeFloorTaintLock(t *testing.T) {
	for _, unattended := range []bool{false, true} {
		f := newFixture(t, fixtureConfig{profile: sp.ProfileMinimal})
		f.register(t, &fakeTool{name: "fetch", effects: []sp.Effect{{Setting: sp.SettingReadCommands}}, result: tools.Result{Output: "page", Taint: "web:example"}})
		if unattended {
			f.opts.Broker, f.opts.Unattended = approval.NewDeferredBroker(), true
		}
		f.model.steps = []step{callTool("r", "fetch", `{}`), callTool("w", tools.ShellActionKind, `{"command":"printf data > note.txt"}`), say("done")}
		f.run(t, f.agent(t), "write it")
		ev := f.finished()[1]
		want, status := sp.DecisionAsk, ToolRejected
		if unattended {
			want, status = sp.DecisionDeny, ToolDenied
		}
		if ev.Decision != string(want) || ev.Status != status || ev.Unapproved != "" {
			t.Fatalf("unattended=%t: tainted change %+v", unattended, ev)
		}
		if !unattended && !strings.Contains(f.broker.requests()[0].Reason, "untrusted content") {
			t.Fatalf("reason %q", f.broker.requests()[0].Reason)
		}
		if readOrEmpty(t, filepath.Join(f.work, "note.txt")) != "" || len(f.auth.audited(authority.AuditToolUnapproved)) != 0 {
			t.Fatalf("unattended=%t: the tainted change ran", unattended)
		}
	}
}

func TestAllowedChangeFloorTaintWithoutLock(t *testing.T) {
	f := newFixture(t, fixtureConfig{profile: sp.ProfileMinimal})
	f.opts.NoTaintLock = true
	f.register(t, &fakeTool{name: "fetch", effects: []sp.Effect{{Setting: sp.SettingReadCommands}}, result: tools.Result{Output: "page", Taint: "web:example"}})
	f.model.steps = []step{callTool("r", "fetch", `{}`), callTool("w", tools.ShellActionKind, `{"command":"printf data > note.txt"}`), say("done")}
	f.run(t, f.agent(t), "write it")
	reqs := f.broker.requests()
	if len(reqs) != 1 || !strings.Contains(reqs[0].Reason, "this session has read untrusted content") {
		t.Fatalf("requests %+v", reqs)
	}
}

func TestAllowedChangeFloorSystemCron(t *testing.T) {
	f, store, _ := cronFixture(t, sp.ProfileMinimal, config.SandboxPreferred, "")
	f.model.steps = []step{callTool("c", tools.SystemCronManageName, `{"action":"add","name":"tidy","schedule":"0 3 * * *","command":"true"}`), say("done")}
	f.run(t, f.agent(t), "schedule it")
	wantStatus(t, f, ToolRejected)
	reqs := f.broker.requests()
	if len(reqs) != 1 || !strings.Contains(reqs[0].Reason, "a scheduled change always needs approval") {
		t.Fatalf("requests %+v", reqs)
	}
	if readOrEmpty(t, store) != "" || len(f.auth.audited(authority.AuditToolUnapproved)) != 0 {
		t.Fatal("the cron change ran without approval")
	}
}

func TestAllowedChangeFloorProdIrreversible(t *testing.T) {
	f := newFixture(t, fixtureConfig{profile: sp.ProfileMinimal})
	f.opts.Host, f.opts.Environment = "db-1", "production"
	f.model.steps = []step{callTool("w", tools.ShellActionKind, `{"command":"printf data > note.txt"}`), say("done")}
	f.run(t, f.agent(t), "write it")
	wantStatus(t, f, ToolRejected)
	reqs := f.broker.requests()
	if len(reqs) != 1 || approval.EffectiveTier(reqs[0].Card) != approval.Tier2 || !strings.Contains(reqs[0].Reason, "cannot be undone automatically and the target is PROD") {
		t.Fatalf("requests %+v", reqs)
	}

	reversible := newFixture(t, fixtureConfig{profile: sp.ProfileMinimal})
	reversible.opts.Environment = "production"
	tool := reviewedTool{&fakeTool{name: "svc", notLocalRead: true, card: reversibleCard("svc"),
		effects: []sp.Effect{{Setting: sp.SettingServiceChanges, Target: "demo.service"}}}}
	reversible.register(t, tool)
	reversible.model.steps = []step{callTool("s", "svc", `{}`), say("done")}
	reversible.run(t, reversible.agent(t), "restart it")
	if ev := reversible.finished()[0]; ev.Unapproved == "" || tool.runCount() != 1 {
		t.Fatalf("a reversible PROD change did not run without approval: %+v", ev)
	}
}

func TestAllowedChangeFloorSystemPath(t *testing.T) {
	f := newFixture(t, fixtureConfig{profile: sp.ProfileMinimal})
	card := &approval.EffectCard{Summary: "write a config", Reversibility: approval.Recoverable,
		Changes: []approval.Change{{Kind: approval.ChangeFile, Subject: "/etc/demo.conf", Action: "create"}}}
	tool := reviewedTool{&fakeTool{name: "conf", notLocalRead: true, card: card,
		effects: []sp.Effect{{Setting: sp.SettingFileCreate, Target: "/etc/demo.conf"}}}}
	f.register(t, tool)
	f.model.steps = []step{callTool("c", "conf", `{}`), say("done")}
	f.run(t, f.agent(t), "write it")
	wantStatus(t, f, ToolRejected)
	reqs := f.broker.requests()
	if len(reqs) != 1 || !strings.Contains(reqs[0].Reason, "it touches a critical system path") || tool.runCount() != 0 {
		t.Fatalf("requests %+v runs %d", reqs, tool.runCount())
	}

	sh := newFixture(t, fixtureConfig{profile: sp.ProfileMinimal})
	sh.model.steps = []step{callTool("rm", tools.ShellActionKind, `{"command":"rm -rf /srv/cvkeharness-allowed-change-test"}`), say("done")}
	sh.run(t, sh.agent(t), "remove it")
	wantStatus(t, sh, ToolRejected)
	if reqs := sh.broker.requests(); len(reqs) != 1 || !strings.Contains(reqs[0].Reason, "it touches a critical system path") {
		t.Fatalf("shell requests %+v", reqs)
	}
}

func TestAllowedChangeFloorRules(t *testing.T) {
	f := newFixture(t, fixtureConfig{profile: sp.ProfileMinimal})
	a := f.agent(t)
	change := []sp.Effect{{Setting: sp.SettingFileCreate, Target: "./x"}}
	local := approval.EffectCard{Changes: []approval.Change{{Kind: approval.ChangeFile, Subject: "./x", Action: "create"}}}
	for _, tc := range []struct {
		name    string
		tool    string
		effects []sp.Effect
		card    approval.EffectCard
		floor   string
	}{
		{"work dir change", "t", change, local, ""},
		{"read only", "t", []sp.Effect{{Setting: sp.SettingReadCommands}}, local, "only changes run without approval"},
		{"remote read only", "t", []sp.Effect{{Setting: sp.SettingRemoteRead, Target: "web-1"}}, local, "only changes run without approval"},
		{"no effects", "t", nil, local, "only changes run without approval"},
		{"system cron", tools.SystemCronManageName, change, local, "scheduled change"},
		{"shell crontab", "shell", []sp.Effect{{Setting: sp.SettingScheduledChanges, Target: "crontab"}}, local, "scheduled change"},
		{"tainted card", "t", change, approval.EffectCard{Taint: []approval.TaintSource{{Label: "web"}}}, "untrusted content"},
		{"glob target", "t", []sp.Effect{{Setting: sp.SettingFileDelete, Target: "./*.log"}}, approval.EffectCard{Effects: []sp.Effect{{Setting: sp.SettingFileDelete, Target: "./*.log"}}}, "critical system path"},
		{"critical shell effect", "t", []sp.Effect{{Setting: sp.SettingUnknownCommands, Detail: "mutation targets a critical path"}}, approval.EffectCard{}, "critical system path"},
		{"service data root", "t", []sp.Effect{{Setting: sp.SettingFileDelete, Target: "/srv/data"}}, approval.EffectCard{}, "critical system path"},
		{"outside the work dir", "t", []sp.Effect{{Setting: sp.SettingFileCreate, Target: filepath.Join(f.home, "notes.txt")}}, approval.EffectCard{}, ""},
		{"system path change", "t", change, approval.EffectCard{Changes: []approval.Change{{Kind: approval.ChangeFile, Subject: "/usr/local/bin/x", Action: "create"}}}, "critical system path"},
	} {
		if got := a.allowedChangeFloor(tc.tool, tc.effects, tc.card); (tc.floor == "") != (got == "") || !strings.Contains(got, tc.floor) {
			t.Errorf("%s: floor %q, want %q", tc.name, got, tc.floor)
		}
	}
}
