package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

// The fleet mapping no longer declares credential access (which the
// reasonable profile denies outright, so fleet could never run): reads of
// targets are remote.read, changes remote.mutations, one per host.
func TestFleetPolicyAcrossProfiles(t *testing.T) {
	hosts := []string{"web1", "web2"}
	want := map[sp.Profile]map[string]sp.Decision{
		sp.ProfileExtraStrict: {"hosts": sp.DecisionAllow, "prepare": sp.DecisionAsk, "reconcile": sp.DecisionAsk, "apply": sp.DecisionDeny, "recover": sp.DecisionDeny},
		sp.ProfileReasonable:  {"hosts": sp.DecisionAllow, "prepare": sp.DecisionAllow, "reconcile": sp.DecisionAllow, "apply": sp.DecisionAsk, "recover": sp.DecisionAsk},
		sp.ProfileLLMAdvisor:  {"hosts": sp.DecisionAllow, "prepare": sp.DecisionAllow, "reconcile": sp.DecisionAllow, "apply": sp.DecisionAsk, "recover": sp.DecisionAsk},
		sp.ProfileLessStrict:  {"hosts": sp.DecisionAllow, "prepare": sp.DecisionAllow, "reconcile": sp.DecisionAllow, "apply": sp.DecisionAsk, "recover": sp.DecisionAsk},
		sp.ProfileMinimal:     {"hosts": sp.DecisionAllow, "prepare": sp.DecisionAllow, "reconcile": sp.DecisionAllow, "apply": sp.DecisionAllow, "recover": sp.DecisionAllow},
	}
	if len(want) != len(sp.Profiles()) {
		t.Fatalf("profile table covers %d of %d profiles", len(want), len(sp.Profiles()))
	}
	for profile, actions := range want {
		policy, err := sp.Resolve(&sp.Selection{Version: sp.SchemaVersion, Profile: profile})
		if err != nil {
			t.Fatal(err)
		}
		for action, decision := range actions {
			effects := recoveryFleetEffects(action, hosts)
			for _, e := range effects {
				if e.Setting == sp.SettingCredentialAccess || e.Setting == sp.SettingNetworkAccess {
					t.Fatalf("%s declares %s", action, e.Setting)
				}
			}
			if got := policy.Evaluate(effects).Decision; got != decision {
				t.Errorf("%s %s = %s, want %s", profile, action, got, decision)
			}
		}
	}
	for _, action := range []string{"prepare", "reconcile", "apply", "recover"} {
		targets := map[string]bool{}
		for _, e := range recoveryFleetEffects(action, hosts) {
			if e.Setting == sp.SettingRemoteRead || e.Setting == sp.SettingRemoteMutation {
				targets[e.Target] = true
			}
		}
		if len(targets) != 2 || !targets["web1"] || !targets["web2"] {
			t.Fatalf("%s remote effects do not name every host: %v", action, targets)
		}
	}
	// A remote.mutations denial denies dispatch; prepare's arguments name
	// its hosts.
	deny := policyWith(t, map[string]string{sp.SettingRemoteMutation: "deny"})
	if v := deny.Evaluate(recoveryFleetEffects("apply", hosts)); v.Decision != sp.DecisionDeny {
		t.Fatal("apply bypassed a remote.mutations denial")
	}
	effects, err := (&RecoveryFleetTool{}).Effects(mustJSON(t, FleetArguments{Action: "prepare", Operations: []recovery.FleetReference{{Host: "web1", ID: strings.Repeat("a", 32), Digest: strings.Repeat("b", 64)}}}))
	if err != nil || effects[0].Setting != sp.SettingRemoteRead || effects[0].Target != "web1" {
		t.Fatalf("prepare effects %+v %v", effects, err)
	}
	if _, err = (&RecoveryFleetTool{}).Effects(mustJSON(t, FleetArguments{Action: "apply", ID: strings.Repeat("a", 32), Digest: strings.Repeat("b", 64)})); err == nil {
		t.Fatal("apply effects without a verified batch")
	}
}

func TestFleetArgumentsCannotSupplyTransportOrWidenBatch(t *testing.T) {
	for _, raw := range []string{`{"action":"apply","id":"id","digest":"digest","operations":[{"host":"host","id":"id","digest":"digest"}]}`, `{"action":"prepare","operations":[{"host":"host","id":"id","digest":"digest","address":"127.0.0.1"}]}`, `{"action":"hosts","digest":"digest"}`, `{"action":"apply","id":"id","digest":"digest","max_hosts":100}`, `{"action":"inspect","id":"id","digest":"digest"}`,
		`{"action":"apply","id":"` + strings.Repeat("a", 32) + `","digest":"` + strings.Repeat("b", 64) + `","id":"` + strings.Repeat("c", 32) + `"}`,
		`{"action":"reconcile","id":"` + strings.Repeat("a", 32) + `"}`,
		`{"action":"prepare","operations":[{"host":"h","id":"short","digest":"short"}]}`} {
		if _, err := decodeFleet(json.RawMessage(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
		if _, err := (&RecoveryFleetTool{}).Effects(json.RawMessage(raw)); err == nil {
			t.Fatalf("effects for %s", raw)
		}
	}
}

func TestFleetToolReadsAndRefusesUnknownBatch(t *testing.T) {
	e, _ := recoveryFixture(t)
	tools, err := NewRecoveryTools(RecoveryToolsConfig{Engine: e})
	if err != nil {
		t.Fatal(err)
	}
	fleet := tools[1]
	res, err := fleet.Run(context.Background(), json.RawMessage(`{"action":"hosts"}`))
	if err != nil || res.Output != "null" || res.Taint != "" {
		t.Fatalf("hosts: %+v %v", res, err)
	}
	effects, _ := fleet.Effects(json.RawMessage(`{"action":"hosts"}`))
	if v := policyWith(t, nil).Evaluate(effects); v.Decision != sp.DecisionAllow {
		t.Fatalf("saved-host listing needs approval: %+v", v)
	}
	raw := json.RawMessage(`{"action":"apply","id":"00000000000000000000000000000000","digest":"0000000000000000000000000000000000000000000000000000000000000000"}`)
	if _, err := fleet.(*RecoveryFleetTool).Review(context.Background(), raw); err == nil {
		t.Fatal("card built for an unknown batch")
	}
	res, err = fleet.Run(context.Background(), raw)
	if err == nil || !res.Failed {
		t.Fatalf("unknown batch apply not reported as failed: %+v %v", res, err)
	}
	if _, err := NewRecoveryTools(RecoveryToolsConfig{}); err == nil {
		t.Fatal("tools built without an engine")
	}
}

func TestFleetRemotePrepareAndDiagnosticArguments(t *testing.T) {
	plan := `{"action":"prepare","requests":[{"host":"web1","changes":[{"action":"replace","path":"/srv/app.conf","content":"x"}]}]}`
	for _, raw := range []string{
		plan,
		`{"action":"diag_service","host":"web1","unit":"nginx.service"}`,
		`{"action":"diag_logs","host":"web1","unit":"nginx.service","lines":200}`,
		`{"action":"diag_fingerprint","host":"web1","path":"/srv/app.conf"}`,
	} {
		if _, err := decodeFleet(json.RawMessage(raw)); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	for _, raw := range []string{
		`{"action":"prepare","requests":[{"host":"web1","changes":[{"action":"replace","path":"/srv/app.conf"}]}],"operations":[{"host":"web1","id":"` + strings.Repeat("a", 32) + `","digest":"` + strings.Repeat("b", 64) + `"}]}`,
		`{"action":"prepare","requests":[{"host":"web1","changes":[{"action":"replace","path":"/srv/app.conf"}],"ssh_service":"mgmt"}]}`,
		`{"action":"prepare","requests":[{"host":"web1","changes":[{"action":"replace","path":"srv/app.conf"}]}]}`,
		`{"action":"prepare","requests":[{"host":"web1","changes":[]}]}`,
		`{"action":"prepare","requests":[{"host":"web1","changes":[{"action":"replace","path":"/a"}]}],"host":"web1"}`,
		`{"action":"diag_service","host":"web1","unit":"-H"}`,
		`{"action":"diag_service","host":"web1","unit":"nginx.service","path":"/x"}`,
		`{"action":"diag_service","unit":"nginx.service"}`,
		`{"action":"diag_logs","host":"web1","unit":"nginx.service","lines":201}`,
		`{"action":"diag_logs","host":"web1","unit":"nginx.service"}`,
		`{"action":"diag_fingerprint","host":"web1","path":"/srv/../etc/shadow"}`,
		`{"action":"diag_fingerprint","host":"web1","path":"/srv/app.conf","id":"` + strings.Repeat("a", 32) + `"}`,
		`{"action":"apply","id":"` + strings.Repeat("a", 32) + `","digest":"` + strings.Repeat("b", 64) + `","host":"web1"}`,
	} {
		if _, err := decodeFleet(json.RawMessage(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	effects, err := (&RecoveryFleetTool{}).Effects(json.RawMessage(plan))
	if err != nil || len(effects) != 2 || effects[0].Setting != sp.SettingRemoteMutation || effects[0].Target != "web1" {
		t.Fatalf("remote prepare effects %+v %v", effects, err)
	}
	effects, err = (&RecoveryFleetTool{}).Effects(json.RawMessage(`{"action":"diag_logs","host":"web1","unit":"nginx.service","lines":5}`))
	if err != nil || len(effects) != 1 || effects[0].Setting != sp.SettingRemoteRead || effects[0].Target != "web1" {
		t.Fatalf("diagnostic effects %+v %v", effects, err)
	}
	if v := policyWith(t, nil).Evaluate(effects); v.Decision != sp.DecisionAllow {
		t.Fatalf("reasonable profile asks for a typed remote read: %+v", v)
	}
	// An unenrolled host is a final refusal before any approval.
	e, _ := recoveryFixture(t)
	tools, err := NewRecoveryTools(RecoveryToolsConfig{Engine: e})
	if err != nil {
		t.Fatal(err)
	}
	var refusal *RefusalError
	if err := tools[1].(Prechecker).Precheck(json.RawMessage(plan)); !errors.As(err, &refusal) || refusal.Target != "web1" {
		t.Fatalf("unenrolled host not refused: %v", err)
	}
	res, err := tools[1].Run(context.Background(), json.RawMessage(`{"action":"diag_service","host":"web1","unit":"nginx.service"}`))
	if !errors.As(err, &refusal) || res.Output != "" {
		t.Fatalf("diagnostic ran on an unenrolled host: %+v %v", res, err)
	}
}

// The reviewed rollout gate is stated on the apply card, and it can only
// be set where it enters the digest: at prepare.
func TestFleetCardStatesRolloutGate(t *testing.T) {
	b := recovery.FleetBatch{Plan: recovery.FleetPlan{Rollout: recovery.FleetRollout{SoakSeconds: 60, HealthUnit: "nginx.service"}}}
	for i := 0; i < 3; i++ {
		b.Plan.Entries = append(b.Plan.Entries, recovery.FleetEntry{Host: recovery.FleetHostPlan{Config: recovery.FleetHost{Name: "web" + string(rune('1'+i))}}})
		b.Outcomes = append(b.Outcomes, recovery.FleetOutcome{State: recovery.Ready})
	}
	b.Digest = strings.Repeat("d", 64)
	card := FleetCard("apply", b)
	if !strings.Contains(card.Summary, "apply to 3 host(s) serially; 60 s soak and health check between hosts (nginx.service active); halts on first failure") || approval.SalientTarget(card) != "batch-dddddddd" {
		t.Fatalf("card %q", card.Summary)
	}
	if card = FleetCard("recover", b); !strings.Contains(card.Summary, "reverse order") {
		t.Fatalf("recover card %q", card.Summary)
	}
	b.Plan.Rollout = recovery.FleetRollout{}
	if card = FleetCard("apply", b); !strings.Contains(card.Summary, "no soak or health check between hosts") {
		t.Fatalf("ungated card %q", card.Summary)
	}
	ref := `"operations":[{"host":"web1","id":"` + strings.Repeat("a", 32) + `","digest":"` + strings.Repeat("b", 64) + `"}]`
	if _, err := decodeFleet(json.RawMessage(`{"action":"prepare",` + ref + `,"rollout":{"soak_seconds":60,"health_files":true}}`)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"action":"apply","id":"` + strings.Repeat("a", 32) + `","digest":"` + strings.Repeat("b", 64) + `","rollout":{"soak_seconds":0,"health_files":true}}`,
		`{"action":"prepare",` + ref + `,"rollout":{"soak_seconds":60}}`,
		`{"action":"prepare",` + ref + `,"rollout":{"soak_seconds":99999,"health_files":true}}`,
		`{"action":"prepare",` + ref + `,"rollout":{"health_unit":"x;y"}}`,
		`{"action":"prepare",` + ref + `,"rollout":{"health_command":"curl localhost"}}`,
	} {
		if _, err := decodeFleet(json.RawMessage(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

// fleetToolFixture is a controller with enrolled hosts (never contacted).
func fleetToolFixture(t *testing.T, hosts int, budget time.Duration) *RecoveryFleetTool {
	t.Helper()
	if !recovery.Supported() {
		t.Skip("recovery executor is unsupported on this platform")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(base, "state")
	s, err := state.Open(filepath.Join(stateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	var fleet recovery.FleetConfig
	for i := range hosts {
		fleet.Hosts = append(fleet.Hosts, recovery.FleetHost{Name: fmt.Sprintf("web%d", i), Address: "192.0.2.1", Port: 22, User: "fleet",
			ExpectedTarget: strings.Repeat(fmt.Sprint(i+1), 64), SSHBinary: "/usr/bin/ssh", IdentityFile: filepath.Join(stateDir, fmt.Sprintf("id%d", i)),
			KnownHostsFile: filepath.Join(stateDir, fmt.Sprintf("known%d", i)), TimeoutSeconds: 20})
	}
	e, err := recovery.New(context.Background(), s, recovery.Options{Roots: []string{base}, Policy: "policy-hash", Fleet: fleet})
	if err != nil {
		t.Fatal(err)
	}
	list, err := NewRecoveryTools(RecoveryToolsConfig{Engine: e, RunBudget: budget})
	if err != nil {
		t.Fatal(err)
	}
	return list[1].(*RecoveryFleetTool)
}

// A gated rollout whose soaks alone outlast the tool deadline is refused
// before approval, with the CLI named as the way to run it.
func TestFleetRolloutMustFitTheToolDeadline(t *testing.T) {
	tool := fleetToolFixture(t, 3, 0)
	req := func(soak int) json.RawMessage {
		a := FleetArguments{Action: "prepare", Rollout: recovery.FleetRollout{SoakSeconds: soak, HealthFiles: true}}
		for i := range 3 {
			a.Requests = append(a.Requests, recovery.FleetPrepareRequest{Host: fmt.Sprintf("web%d", i), Changes: []recovery.Change{{Action: "create", Path: "/srv/app/x", Content: "x"}}})
		}
		return mustJSON(t, a)
	}
	// 2 soaks of 900 s exceed the default five-minute deadline.
	err := tool.Precheck(req(900))
	var refusal *RefusalError
	if !errors.As(err, &refusal) || !errors.Is(err, ErrNotApprovable) || !strings.Contains(err.Error(), "recovery fleet apply") || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("over-budget rollout: %v", err)
	}
	if _, err = tool.Review(context.Background(), req(900)); err == nil {
		t.Fatal("card built for an over-budget rollout")
	}
	// 2 soaks of 60 s plus 3 transport timeouts of 20 s fit.
	if err = tool.Precheck(req(60)); err != nil {
		t.Fatalf("rollout inside the deadline refused: %v", err)
	}
	// A longer caller deadline admits the long soak.
	if err = fleetToolFixture(t, 3, time.Hour).Precheck(req(900)); err != nil {
		t.Fatalf("rollout inside a one-hour deadline refused: %v", err)
	}
	// The same rule binds apply of a batch prepared elsewhere (the CLI).
	b := recovery.FleetBatch{Plan: recovery.FleetPlan{Rollout: recovery.FleetRollout{SoakSeconds: 900, HealthUnit: "nginx.service"}}}
	for _, h := range tool.cfg.Engine.FleetHosts() {
		b.Plan.Entries = append(b.Plan.Entries, recovery.FleetEntry{Host: recovery.FleetHostPlan{Config: h}})
	}
	if err = tool.checkBudget(b.Plan.Rollout, batchHostConfigs(b)); !errors.Is(err, ErrNotApprovable) {
		t.Fatalf("over-budget batch apply: %v", err)
	}
}

// Item 5: a fleet card's header names the hosts the call reaches, never the
// controller: it is never verified, and PROD when a host is.
func TestFleetCardTargetNamesTheHosts(t *testing.T) {
	tool := &RecoveryFleetTool{cfg: RecoveryToolsConfig{Session: RecoverySession{Host: "controller"}}}
	remote := func(hosts ...string) []sp.Effect {
		var out []sp.Effect
		for _, h := range hosts {
			out = append(out, sp.Effect{Setting: sp.SettingRemoteMutation, Target: h})
		}
		return out
	}
	if got := tool.fleetTarget(recoveryFleetEffects("list", nil)); got != (approval.Target{Host: "controller"}) {
		t.Fatalf("local listing target = %+v", got)
	}
	got := tool.fleetTarget(remote("web-1", "web-2", "web-1"))
	if got != (approval.Target{Host: "fleet web-1, web-2 (2 hosts)"}) {
		t.Fatalf("fleet target = %+v", got)
	}
	got = tool.fleetTarget(remote("web-1", "db-prod-2", "cache", "queue", "edge"))
	if got.Host != "fleet web-1, db-prod-2, cache +2 more (5 hosts)" || got.Environment != "prod" || got.Verified {
		t.Fatalf("fleet target with a PROD host = %+v", got)
	}
	long := strings.Repeat("h", 60)
	if got := tool.fleetTarget(remote(long, "b")); len(got.Host) > 64 || !strings.HasSuffix(got.Host, "(2 hosts)") {
		t.Fatalf("long host names: %q", got.Host)
	}
}
