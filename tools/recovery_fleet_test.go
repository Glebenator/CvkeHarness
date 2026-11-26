package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func TestFleetPolicyIncludesRemoteMutationAndCredentialUse(t *testing.T) {
	tool := &RecoveryFleetTool{}
	for _, setting := range []string{sp.SettingRemoteMutation, sp.SettingCredentialAccess, sp.SettingServiceChanges, sp.SettingNetworkAccess} {
		policy := policyWith(t, map[string]string{sp.SettingCredentialAccess: "ask", setting: "deny"})
		for _, action := range []string{"apply", "recover"} {
			effects, err := tool.Effects(mustJSON(t, FleetArguments{Action: action, ID: strings.Repeat("a", 32), Digest: strings.Repeat("b", 64)}))
			if err != nil {
				t.Fatal(err)
			}
			if v := policy.Evaluate(effects); v.Decision != sp.DecisionDeny {
				t.Fatalf("%s bypassed %s denial", action, setting)
			}
		}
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
