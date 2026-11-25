package securitypolicy

import (
	"testing"
)

func fields(notices []Deprecation) map[string]Deprecation {
	out := make(map[string]Deprecation, len(notices))
	for _, notice := range notices {
		out[notice.Field] = notice
	}
	return out
}

func TestLegacyJudgeLoadsAsAdvisorWithNotice(t *testing.T) {
	for _, spelling := range []Profile{ProfileLLMJudge, " LLM_Judge "} {
		policy := mustResolve(t, &Selection{Version: 1, Profile: spelling})
		if policy.Profile != ProfileLLMAdvisor || !policy.Advisor() {
			t.Fatalf("%q loaded as %s", spelling, policy.Profile)
		}
		notices := fields(policy.Deprecations())
		if n, ok := notices["profile"]; !ok || n.From != string(ProfileLLMJudge) || n.To != string(ProfileLLMAdvisor) || n.Message == "" {
			t.Fatalf("missing profile deprecation: %#v", policy.Deprecations())
		}
		for _, id := range judgeStricterThanAdvisor {
			if policy.Decision(id) != DecisionAsk || policy.Origin(id) != OriginOverride {
				t.Errorf("%s = %s (%s), want pinned ask", id, policy.Decision(id), policy.Origin(id))
			}
			if _, ok := notices[id]; !ok {
				t.Errorf("no notice for pinned %s", id)
			}
		}
	}
}

// v1JudgeBundle is the v1 llm_judge bundle (llm_review = judge then human).
func v1JudgeBundle() map[string]string {
	out := map[string]string{}
	for _, setting := range decisionSettings() {
		out[setting.ID] = legacyDecisionLLMReview
	}
	out[SettingReadCommands] = "allow"
	out[SettingRawDeviceAccess] = "deny"
	out[SettingCredentialAccess] = "deny"
	delete(out, SettingRemoteRead) // did not exist in v1
	return out
}

func TestJudgeMigrationNeverLoosens(t *testing.T) {
	policy := mustResolve(t, &Selection{Version: 1, Profile: ProfileLLMJudge})
	for id, legacy := range v1JudgeBundle() {
		old := Decision(legacy)
		if legacy == legacyDecisionLLMReview {
			old = DecisionAsk // the v1 judge never auto-allowed
		}
		if got := policy.Decision(id); got.rank() < old.rank() {
			t.Errorf("%s loosened from %s to %s", id, legacy, got)
		}
	}
}

func TestJudgeMigrationKeepsOperatorOverrides(t *testing.T) {
	policy := mustResolve(t, &Selection{Profile: ProfileLLMJudge, Overrides: map[string]string{SettingFileCreate: "allow"}})
	if got := policy.Decision(SettingFileCreate); got != DecisionAllow {
		t.Fatalf("explicit operator override replaced: %s", got)
	}
	if got := policy.Decision(SettingFileAppend); got != DecisionAsk {
		t.Fatalf("append not pinned: %s", got)
	}
}

func TestLLMReviewOverrideLoadsAsAsk(t *testing.T) {
	policy := mustResolve(t, &Selection{Version: 1, Profile: ProfileMinimal, Overrides: map[string]string{
		SettingFileDelete: "llm_review", SettingNetworkAccess: " LLM_REVIEW ", SettingPackageChanges: "deny",
	}})
	for _, id := range []string{SettingFileDelete, SettingNetworkAccess} {
		if got := policy.Decision(id); got != DecisionAsk {
			t.Errorf("%s = %s, want ask", id, got)
		}
	}
	if got := policy.Decision(SettingPackageChanges); got != DecisionDeny {
		t.Errorf("unrelated override changed: %s", got)
	}
	notices := policy.Deprecations()
	if len(notices) != 2 || notices[0].Field != SettingFileDelete || notices[1].Field != SettingNetworkAccess {
		t.Fatalf("want two notices in sorted order, got %#v", notices)
	}
	if err := DefaultSelection().SetOverride(SettingFileDelete, "llm_review"); err == nil {
		t.Fatal("new selections must not accept llm_review")
	}
}

func TestYOLOLoadsAsMinimal(t *testing.T) {
	policy := mustResolve(t, &Selection{Version: 1, Profile: "yolo"})
	if policy.Profile != ProfileMinimal || !policy.Bool(SettingProtectCritical) || !policy.Bool(SettingProtectCredentials) {
		t.Fatalf("yolo migrated to %s with protections %v/%v", policy.Profile, policy.Bool(SettingProtectCritical), policy.Bool(SettingProtectCredentials))
	}
	if n := fields(policy.Deprecations())["profile"]; n.From != "yolo" || n.To != string(ProfileMinimal) {
		t.Fatalf("missing yolo notice: %#v", policy.Deprecations())
	}
}

func TestCurrentSelectionsHaveNoNotices(t *testing.T) {
	for _, bundle := range Profiles() {
		for _, version := range []int{0, 1, SchemaVersion} {
			policy := mustResolve(t, &Selection{Version: version, Profile: bundle.ID})
			if len(policy.Deprecations()) != 0 {
				t.Errorf("%s v%d produced notices: %#v", bundle.ID, version, policy.Deprecations())
			}
		}
	}
}

func TestMigratedSelectionHashesLikeItsLegacyForm(t *testing.T) {
	legacy := &Selection{Version: 1, Profile: ProfileLLMJudge, Overrides: map[string]string{SettingNetworkAccess: "llm_review"}}
	migrated := legacy.Clone()
	migrated.Migrate()
	if migrated.Version != SchemaVersion {
		t.Fatalf("version = %d", migrated.Version)
	}
	a, b := mustResolve(t, legacy), mustResolve(t, migrated)
	if a.Hash != b.Hash {
		t.Fatalf("persisting the migration changed the hash: %s vs %s", a.Hash, b.Hash)
	}
	if len(b.Deprecations()) != 0 {
		t.Fatalf("re-migrating produced notices: %#v", b.Deprecations())
	}
}
