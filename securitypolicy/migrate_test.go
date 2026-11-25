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
	var notices []Deprecation
	for _, notice := range policy.Deprecations() {
		if notice.From == legacyDecisionLLMReview {
			notices = append(notices, notice)
		}
	}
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
		policy := mustResolve(t, &Selection{Version: SchemaVersion, Profile: bundle.ID})
		if len(policy.Deprecations()) != 0 || policy.OverrideCount() != 0 {
			t.Errorf("%s produced notices: %#v", bundle.ID, policy.Deprecations())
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

// v1LegacyProfiles are the profile names a v1 selection could carry.
var v1LegacyProfiles = []Profile{ProfileExtraStrict, ProfileReasonable, ProfileLLMJudge, ProfileLessStrict, ProfileMinimal, legacyProfileYOLO}

// v1 classified every ssh command as network.outbound and, with a remote
// command, also remote.mutations; v2's remote.read must not end up looser
// than the strictest of the two for any migrated selection.
func TestLegacyRemoteReadNeverLooserThanV1SSH(t *testing.T) {
	decisions := []string{"allow", "ask", "deny", "llm_review"}
	for _, profile := range v1LegacyProfiles {
		for _, version := range []int{0, 1} {
			for _, network := range append([]string{""}, decisions...) {
				for _, mutation := range append([]string{""}, decisions...) {
					overrides := map[string]string{}
					if network != "" {
						overrides[SettingNetworkAccess] = network
					}
					if mutation != "" {
						overrides[SettingRemoteMutation] = mutation
					}
					policy := mustResolve(t, &Selection{Version: version, Profile: profile, Overrides: overrides})
					v1 := policy.Decision(SettingNetworkAccess)
					if m := policy.Decision(SettingRemoteMutation); m.rank() > v1.rank() {
						v1 = m
					}
					got := policy.Evaluate([]Effect{{Setting: SettingRemoteRead, Target: "host"}}).Decision
					if got.rank() < v1.rank() {
						t.Errorf("%s v%d network=%q mutations=%q: remote.read %s, v1 enforced %s", profile, version, network, mutation, got, v1)
					}
				}
			}
		}
	}
}

func TestLegacyRemoteReadPinHasNotice(t *testing.T) {
	policy := mustResolve(t, &Selection{Version: 1, Profile: ProfileLLMJudge, Overrides: map[string]string{SettingRemoteMutation: "deny"}})
	if got := policy.Decision(SettingRemoteRead); got != DecisionDeny || policy.Origin(SettingRemoteRead) != OriginOverride {
		t.Fatalf("remote.read = %s (%s), want pinned deny", got, policy.Origin(SettingRemoteRead))
	}
	if n, ok := fields(policy.Deprecations())[SettingRemoteRead]; !ok || n.To != "deny" || n.Message == "" {
		t.Fatalf("missing remote.read notice: %#v", policy.Deprecations())
	}
	// Minimal allowed all ssh in v1: nothing to pin.
	if minimal := mustResolve(t, &Selection{Version: 1, Profile: ProfileMinimal}); minimal.Origin(SettingRemoteRead) != OriginProfile {
		t.Fatalf("minimal remote.read pinned without cause")
	}
	// Current-schema selections are not legacy and keep the profile default.
	if current := mustResolve(t, &Selection{Version: SchemaVersion, Profile: ProfileReasonable}); current.Origin(SettingRemoteRead) != OriginProfile {
		t.Fatalf("v2 selection got a legacy pin")
	}
}

// v1 reused session approvals only for plain ask decisions (never for
// llm_review) and yolo had reuse off; no migrated selection may gain reuse.
func TestLegacyMigrationNeverGainsApprovalReuse(t *testing.T) {
	cases := map[string]*Selection{
		"yolo":                       {Version: 1, Profile: legacyProfileYOLO},
		"less_strict unknown review": {Version: 1, Profile: ProfileLessStrict},
		"minimal llm_review":         {Version: 1, Profile: ProfileMinimal, Overrides: map[string]string{SettingFileDelete: "llm_review"}},
		"judge explicit reuse":       {Version: 1, Profile: ProfileLLMJudge, Overrides: map[string]string{SettingRememberApprovals: "true"}},
		"less_strict explicit reuse": {Version: 0, Profile: ProfileLessStrict, Overrides: map[string]string{SettingRememberApprovals: " TRUE "}},
	}
	for name, selection := range cases {
		policy := mustResolve(t, selection)
		if policy.Bool(SettingRememberApprovals) {
			t.Errorf("%s: migrated selection gained session approval reuse", name)
		}
		if _, ok := fields(policy.Deprecations())[SettingRememberApprovals]; !ok {
			t.Errorf("%s: no reuse notice: %#v", name, policy.Deprecations())
		}
	}
	// v1 minimal reused plain asks; that is kept.
	if policy := mustResolve(t, &Selection{Version: 1, Profile: ProfileMinimal}); !policy.Bool(SettingRememberApprovals) {
		t.Errorf("minimal lost reuse it had in v1")
	}
	// An explicit yolo reuse=true had reuse in v1 and is respected.
	if policy := mustResolve(t, &Selection{Version: 1, Profile: legacyProfileYOLO, Overrides: map[string]string{SettingRememberApprovals: "true"}}); !policy.Bool(SettingRememberApprovals) {
		t.Errorf("explicit yolo reuse override discarded")
	}
}

func TestLegacySelectionsMigrateIdempotently(t *testing.T) {
	for _, profile := range v1LegacyProfiles {
		legacy := &Selection{Version: 1, Profile: profile, Overrides: map[string]string{SettingNetworkAccess: "llm_review"}}
		migrated := legacy.Clone()
		migrated.Migrate()
		a, b := mustResolve(t, legacy), mustResolve(t, migrated)
		if a.Hash != b.Hash || len(b.Deprecations()) != 0 {
			t.Errorf("%s: persisted migration differs (hash %s vs %s, notices %#v)", profile, a.Hash, b.Hash, b.Deprecations())
		}
	}
}
