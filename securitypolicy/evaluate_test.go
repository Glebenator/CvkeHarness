package securitypolicy

import (
	"slices"
	"strings"
	"testing"
)

func TestEvaluateLattice(t *testing.T) {
	read := Effect{Setting: SettingReadCommands, Detail: "ls"}
	create := Effect{Setting: SettingFileCreate, Target: "/tmp/a"}
	overwrite := Effect{Setting: SettingFileOverwrite, Target: "/etc/hosts"}
	del := Effect{Setting: SettingFileDelete, Target: "/srv/data"}
	creds := Effect{Setting: SettingCredentialAccess, Target: "~/.ssh/id_ed25519"}
	unknown := Effect{Setting: "filesystem.teleport"}
	boolSetting := Effect{Setting: SettingProtectCritical}

	cases := []struct {
		name     string
		effects  []Effect
		want     Decision
		deciding []Effect
	}{
		{"empty fails closed", nil, DecisionDeny, nil},
		{"single allow", []Effect{read}, DecisionAllow, []Effect{read}},
		{"all allow keeps every effect", []Effect{read, create}, DecisionAllow, []Effect{read, create}},
		{"ask beats allow", []Effect{read, overwrite, create}, DecisionAsk, []Effect{overwrite}},
		{"deny beats ask", []Effect{overwrite, creds, del}, DecisionDeny, []Effect{creds}},
		{"deny wins regardless of order", []Effect{creds, overwrite}, DecisionDeny, []Effect{creds}},
		{"every deciding effect reported", []Effect{overwrite, read, del}, DecisionAsk, []Effect{overwrite, del}},
		{"unknown setting fails closed", []Effect{read, unknown}, DecisionDeny, []Effect{unknown}},
		{"non-decision setting fails closed", []Effect{boolSetting}, DecisionDeny, []Effect{boolSetting}},
	}
	policy := mustResolve(t, DefaultSelection())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verdict := policy.Evaluate(tc.effects)
			if verdict.Decision != tc.want {
				t.Fatalf("Decision = %s, want %s (%v)", verdict.Decision, tc.want, verdict.Reasons)
			}
			if !slices.Equal(verdict.Deciding, tc.deciding) {
				t.Fatalf("Deciding = %v, want %v", verdict.Deciding, tc.deciding)
			}
			if len(verdict.Reasons) == 0 || (len(tc.deciding) > 0 && len(verdict.Reasons) != len(tc.deciding)) {
				t.Fatalf("Reasons = %v", verdict.Reasons)
			}
		})
	}
}

func TestEvaluateZeroPolicyDeniesEverything(t *testing.T) {
	var zero EffectivePolicy
	for _, setting := range decisionSettings() {
		if got := zero.Evaluate([]Effect{{Setting: setting.ID}}).Decision; got != DecisionDeny {
			t.Errorf("zero policy: %s = %s", setting.ID, got)
		}
	}
}

func TestEvaluateReasons(t *testing.T) {
	policy := mustResolve(t, &Selection{Version: SchemaVersion, Profile: ProfileReasonable, Overrides: map[string]string{SettingFileDelete: "deny"}})
	verdict := policy.Evaluate([]Effect{
		{Setting: SettingFileDelete, Detail: "rm -rf", Target: "/srv/x\x1b[2J"},
		{Setting: SettingFileOverwrite},
	})
	if verdict.Decision != DecisionDeny || len(verdict.Reasons) != 1 {
		t.Fatalf("verdict = %#v", verdict)
	}
	reason := verdict.Reasons[0]
	for _, want := range []string{"Delete files", "deny", "override", "rm -rf", `\x1b`} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason %q missing %q", reason, want)
		}
	}
	if strings.Contains(reason, "\x1b") {
		t.Errorf("reason carries a raw escape: %q", reason)
	}
	ask := policy.Evaluate([]Effect{{Setting: SettingFileOverwrite}})
	if !strings.Contains(ask.Reasons[0], "reasonable profile") {
		t.Errorf("profile origin missing: %q", ask.Reasons[0])
	}
}

// The advisor is advisory only: no profile, override or flag reachable from a
// Selection can make Evaluate return allow for an effect the same selection
// without the advisor would ask or deny.
func TestAdvisorCannotUpgradeToAllow(t *testing.T) {
	overrides := map[string]string{SettingFileDelete: "deny", SettingNetworkAccess: "allow"}
	advisor := mustResolve(t, &Selection{Version: SchemaVersion, Profile: ProfileLLMAdvisor, Overrides: overrides})
	plain := mustResolve(t, &Selection{Version: SchemaVersion, Profile: ProfileReasonable, Overrides: overrides})
	for _, setting := range decisionSettings() {
		effects := []Effect{{Setting: setting.ID}}
		if a, p := advisor.Evaluate(effects).Decision, plain.Evaluate(effects).Decision; a != p {
			t.Errorf("%s: advisor %s vs plain %s", setting.ID, a, p)
		}
	}
}

func TestEvaluateQuotesDetail(t *testing.T) {
	policy := mustResolve(t, nil)
	verdict := policy.Evaluate([]Effect{{Setting: SettingFileDelete, Detail: "rm\nreasonable: allow\x1b[2J"}})
	reason := verdict.Reasons[0]
	if strings.ContainsAny(reason, "\n\x1b") || !strings.Contains(reason, `\n`) {
		t.Fatalf("detail not quoted: %q", reason)
	}
}
