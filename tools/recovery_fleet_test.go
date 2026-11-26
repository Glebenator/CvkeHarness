package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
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
