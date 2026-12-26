// Tests profile defaults, override resolution, policy validation, and summaries.

package securitypolicy

import (
	"slices"
	"strings"
	"testing"
)

func mustResolve(t *testing.T, selection *Selection) EffectivePolicy {
	t.Helper()
	policy, err := Resolve(selection)
	if err != nil {
		t.Fatalf("Resolve(%#v): %v", selection, err)
	}
	return policy
}

func decisionSettings() []Setting {
	var out []Setting
	for _, setting := range Catalog() {
		if setting.Kind == KindDecision {
			out = append(out, setting)
		}
	}
	return out
}

func TestEveryBundleDefinesExactlyTheCatalog(t *testing.T) {
	for _, bundle := range Profiles() {
		if len(bundle.Values) != len(Catalog()) {
			t.Errorf("%s defines %d values, catalog has %d", bundle.ID, len(bundle.Values), len(Catalog()))
		}
		policy := mustResolve(t, &Selection{Version: SchemaVersion, Profile: bundle.ID})
		for _, setting := range Catalog() {
			if err := validateValue(setting, policy.Value(setting.ID)); err != nil {
				t.Errorf("%s has invalid %s=%q: %v", bundle.ID, setting.ID, policy.Value(setting.ID), err)
			}
		}
		if _, ok := bundleRevision[bundle.ID]; !ok {
			t.Errorf("%s has no bundle revision", bundle.ID)
		}
	}
}

func TestProfilesAreTheV2Set(t *testing.T) {
	var got []Profile
	for _, bundle := range Profiles() {
		got = append(got, bundle.ID)
	}
	want := []Profile{ProfileExtraStrict, ProfileReasonable, ProfileLLMAdvisor, ProfileLessStrict, ProfileMinimal, ProfileAuto}
	if !slices.Equal(got, want) {
		t.Fatalf("Profiles() = %v, want %v", got, want)
	}
}

func TestProfileStrictnessIsMonotonic(t *testing.T) {
	order := []Profile{ProfileExtraStrict, ProfileReasonable, ProfileLessStrict, ProfileMinimal}
	for _, setting := range decisionSettings() {
		for i := 1; i < len(order); i++ {
			stricter := mustResolve(t, &Selection{Version: SchemaVersion, Profile: order[i-1]}).Decision(setting.ID)
			looser := mustResolve(t, &Selection{Version: SchemaVersion, Profile: order[i]}).Decision(setting.ID)
			if stricter.rank() < looser.rank() {
				t.Errorf("%s: %s=%s is looser than %s=%s", setting.ID, order[i-1], stricter, order[i], looser)
			}
		}
	}
}

func TestProfilePrecedence(t *testing.T) {
	cases := []struct {
		name      string
		selection *Selection
		setting   string
		want      Decision
		origin    Origin
	}{
		{"default is reasonable", nil, SettingFileDelete, DecisionAsk, OriginProfile},
		{"extra strict denies delete", &Selection{Version: SchemaVersion, Profile: ProfileExtraStrict}, SettingFileDelete, DecisionDeny, OriginProfile},
		{"less strict asks delete", &Selection{Version: SchemaVersion, Profile: ProfileLessStrict}, SettingFileDelete, DecisionAsk, OriginProfile},
		{"minimal allows delete", &Selection{Version: SchemaVersion, Profile: ProfileMinimal}, SettingFileDelete, DecisionAllow, OriginProfile},
		{"credentials stay denied under reasonable", nil, SettingCredentialAccess, DecisionDeny, OriginProfile},
		{"override tightens profile", &Selection{Version: SchemaVersion, Profile: ProfileMinimal, Overrides: map[string]string{SettingFileDelete: "deny"}}, SettingFileDelete, DecisionDeny, OriginOverride},
		{"override loosens profile", &Selection{Version: SchemaVersion, Profile: ProfileExtraStrict, Overrides: map[string]string{SettingFileDelete: " Allow "}}, SettingFileDelete, DecisionAllow, OriginOverride},
		{"override is isolated", &Selection{Version: SchemaVersion, Profile: ProfileReasonable, Overrides: map[string]string{SettingFileDelete: "deny"}}, SettingFileOverwrite, DecisionAsk, OriginProfile},
		{"unknown setting fails closed", nil, "nope.unknown", DecisionDeny, ""},
		{"non-decision setting fails closed", nil, SettingProtectCritical, DecisionDeny, OriginProfile},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy := mustResolve(t, tc.selection)
			if got := policy.Decision(tc.setting); got != tc.want {
				t.Fatalf("Decision(%s) = %s, want %s", tc.setting, got, tc.want)
			}
			if got := policy.Origin(tc.setting); got != tc.origin {
				t.Fatalf("Origin(%s) = %q, want %q", tc.setting, got, tc.origin)
			}
		})
	}
}

func TestRemoteReadDefaults(t *testing.T) {
	for _, bundle := range Profiles() {
		policy := mustResolve(t, &Selection{Version: SchemaVersion, Profile: bundle.ID})
		want := policy.Decision(SettingReadCommands)
		if bundle.ID == ProfileExtraStrict || bundle.ID == ProfileAuto {
			want = DecisionAsk
		}
		if got := policy.Decision(SettingRemoteRead); got != want {
			t.Errorf("%s remote.read = %s, want %s", bundle.ID, got, want)
		}
		if policy.Decision(SettingRemoteMutation).rank() < policy.Decision(SettingRemoteRead).rank() {
			t.Errorf("%s: remote.mutations looser than remote.read", bundle.ID)
		}
	}
}

func TestAutoBundle(t *testing.T) {
	auto := mustResolve(t, &Selection{Version: SchemaVersion, Profile: ProfileAuto})
	if !auto.AutoReview() || mustResolve(t, nil).AutoReview() {
		t.Fatal("AutoReview() must be true only under auto")
	}
	for _, setting := range decisionSettings() {
		want := DecisionAsk
		switch setting.ID {
		case SettingReadCommands:
			want = DecisionAllow
		case SettingRawDeviceAccess:
			want = DecisionDeny
		}
		if got := auto.Decision(setting.ID); got != want {
			t.Errorf("auto %s = %s, want %s", setting.ID, got, want)
		}
	}
	if !auto.Bool(SettingProtectCritical) || !auto.Bool(SettingProtectCredentials) {
		t.Error("auto must keep both path protections")
	}
	for id, want := range map[string]int{SettingMaxCommandBytes: 32768, SettingMaxSegments: 32, SettingTimeoutSeconds: 120, SettingMaxOutputBytes: 32768} {
		if got := auto.Int(id); got != want {
			t.Errorf("auto %s = %d, want %d", id, got, want)
		}
	}
}

func TestAdvisorIsReasonablePlusAdviceOnly(t *testing.T) {
	advisor := mustResolve(t, &Selection{Version: SchemaVersion, Profile: ProfileLLMAdvisor})
	reasonable := mustResolve(t, &Selection{Version: SchemaVersion, Profile: ProfileReasonable})
	if !advisor.Advisor() || reasonable.Advisor() {
		t.Fatalf("Advisor(): advisor=%v reasonable=%v", advisor.Advisor(), reasonable.Advisor())
	}
	for _, setting := range Catalog() {
		if advisor.Value(setting.ID) != reasonable.Value(setting.ID) {
			t.Errorf("advisor %s=%q differs from reasonable %q", setting.ID, advisor.Value(setting.ID), reasonable.Value(setting.ID))
		}
	}
	for _, setting := range decisionSettings() {
		effects := []Effect{{Setting: setting.ID}}
		if got, want := advisor.Evaluate(effects).Decision, reasonable.Evaluate(effects).Decision; got != want {
			t.Errorf("advisor evaluates %s to %s, reasonable to %s", setting.ID, got, want)
		}
	}
}

func TestInvalidSelectionFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input Selection
		field string
	}{
		{"missing version", Selection{}, "version"},
		{"old version", Selection{Version: 1}, "version"},
		{"future version", Selection{Version: SchemaVersion + 1}, "version"},
		{"unknown profile", Selection{Version: SchemaVersion, Profile: "mystery"}, "profile"},
		{"unknown setting", Selection{Version: SchemaVersion, Overrides: map[string]string{"unknown.setting": "allow"}}, "unknown.setting"},
		{"bad decision", Selection{Version: SchemaVersion, Overrides: map[string]string{SettingFileDelete: "maybe"}}, SettingFileDelete},
		{"bad bool", Selection{Version: SchemaVersion, Overrides: map[string]string{SettingProtectCritical: "yes"}}, SettingProtectCritical},
		{"int out of range", Selection{Version: SchemaVersion, Overrides: map[string]string{SettingMaxSegments: "65"}}, SettingMaxSegments},
		{"unknown list", Selection{Version: SchemaVersion, Lists: map[string][]string{"hosts.allow": {"a"}}}, "hosts.allow"},
		{"control char", Selection{Version: SchemaVersion, Lists: map[string][]string{ListServiceAllow: {"nginx\n.service"}}}, ListServiceAllow},
		{"oversized entry", Selection{Version: SchemaVersion, Lists: map[string][]string{ListServiceAllow: {strings.Repeat("a", maxListEntryByte+1)}}}, ListServiceAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Resolve(&tc.input); err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("Resolve() = %v, want error naming %s", err, tc.field)
			}
		})
	}
}

func TestResolveDoesNotMutateInputAndPolicyIsIsolated(t *testing.T) {
	selection := &Selection{Version: SchemaVersion, Profile: " Reasonable ", Lists: map[string][]string{ListServiceDeny: {"b", "a"}}}
	policy := mustResolve(t, selection)
	if selection.Profile != " Reasonable " || selection.Version != SchemaVersion || selection.Overrides != nil || selection.Lists[ListServiceDeny][0] != "b" {
		t.Fatalf("Resolve mutated its input: %#v", selection)
	}
	list := policy.List(ListServiceDeny)
	list[0] = "tampered"
	if got := policy.List(ListServiceDeny); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("List leaked internal state: %v", got)
	}
}

func TestApplyProfileClearsOverridesKeepsLists(t *testing.T) {
	selection := DefaultSelection()
	selection.Lists = map[string][]string{ListServiceAllow: {"nginx.service"}}
	if err := selection.SetOverride(SettingNetworkAccess, "deny"); err != nil {
		t.Fatal(err)
	}
	if err := selection.ApplyProfile(ProfileMinimal); err != nil {
		t.Fatal(err)
	}
	if selection.Profile != ProfileMinimal || len(selection.Overrides) != 0 || len(selection.Lists[ListServiceAllow]) != 1 {
		t.Fatalf("unexpected selection after apply: %#v", selection)
	}
	if err := selection.ApplyProfile("mystery"); err == nil {
		t.Fatal("ApplyProfile must reject unknown profiles")
	}
}

func TestSummary(t *testing.T) {
	policy := mustResolve(t, &Selection{Version: SchemaVersion, Profile: ProfileLessStrict, Overrides: map[string]string{SettingFileDelete: "deny", SettingNetworkAccess: "ask"}})
	if got := policy.Summary(); got != "less strict + 2 overrides" {
		t.Fatalf("Summary() = %q", got)
	}
}

func TestMalformedListsAreRejectedNotDropped(t *testing.T) {
	for name, lists := range map[string]map[string][]string{
		"unknown empty list": {"services.denyy": {}},
		"unknown nil list":   {"services.denyy": nil},
		"blank entry":        {ListServiceDeny: {"   "}},
		"empty entry":        {ListServiceDeny: {"sshd.service", ""}},
	} {
		if _, err := Resolve(&Selection{Version: SchemaVersion, Profile: ProfileReasonable, Lists: lists}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Resolve(&Selection{Version: SchemaVersion, Profile: ProfileReasonable, Lists: map[string][]string{ListServiceDeny: {}}}); err != nil {
		t.Errorf("known empty list rejected: %v", err)
	}
}

func TestRemovedApprovalReuseSetting(t *testing.T) {
	const id = "approval.reuse_this_session"
	if _, ok := SettingByID(id); ok {
		t.Error("approval reuse is still in the setting catalogue")
	}
	for _, bundle := range Profiles() {
		if _, ok := bundle.Values[id]; ok {
			t.Errorf("%s still supplies an approval reuse value", bundle.ID)
		}
	}
	checkError := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "unknown security setting") ||
			!strings.Contains(err.Error(), id) || !strings.Contains(err.Error(), "removed because every approval is single-use") {
			t.Errorf("removed setting error = %v", err)
		}
	}
	s := DefaultSelection()
	checkError(s.SetOverride(id, "true"))
	s.Overrides = map[string]string{id: "false"}
	_, err := Resolve(s)
	checkError(err)
}

func TestAllowedChangesSetting(t *testing.T) {
	order := []Profile{ProfileExtraStrict, ProfileReasonable, ProfileLLMAdvisor, ProfileLessStrict, ProfileMinimal, ProfileAuto}
	for _, profile := range order {
		policy := mustResolve(t, &Selection{Version: SchemaVersion, Profile: profile})
		want := AllowedChangesAsk
		if profile == ProfileMinimal {
			want = AllowedChangesRun
		}
		if got := policy.Value(SettingAllowedChanges); got != want {
			t.Errorf("%s %s = %q, want %q", profile, SettingAllowedChanges, got, want)
		}
		if policy.RunsAllowedChanges() != (want == AllowedChangesRun) {
			t.Errorf("%s RunsAllowedChanges = %t", profile, policy.RunsAllowedChanges())
		}
		if policy.Decision(SettingAllowedChanges) != DecisionDeny {
			t.Errorf("%s: a choice setting must not read as a decision", profile)
		}
	}
	base := mustResolve(t, &Selection{Version: SchemaVersion, Profile: ProfileReasonable})
	run := mustResolve(t, &Selection{Version: SchemaVersion, Profile: ProfileReasonable, Overrides: map[string]string{SettingAllowedChanges: " Run "}})
	auto := Selection{Version: SchemaVersion, Profile: ProfileAuto}
	if err := auto.SetOverride(SettingAllowedChanges, AllowedChangesRun); err != nil {
		t.Fatal(err)
	}
	if p, err := Resolve(&auto); err != nil || p.RunsAllowedChanges() {
		t.Errorf("auto runs allowed changes without a reviewer: %v", err)
	}
	if !run.RunsAllowedChanges() || run.Origin(SettingAllowedChanges) != OriginOverride || run.Hash == base.Hash {
		t.Fatalf("override: runs %t origin %q hash changed %t", run.RunsAllowedChanges(), run.Origin(SettingAllowedChanges), run.Hash != base.Hash)
	}
	if _, err := Resolve(&Selection{Version: SchemaVersion, Profile: ProfileReasonable, Overrides: map[string]string{SettingAllowedChanges: "allow"}}); err == nil {
		t.Fatal("approval.allowed_changes accepted allow")
	}
	var s Selection
	if err := s.SetOverride(SettingAllowedChanges, "silent"); err == nil {
		t.Fatal("SetOverride accepted an unknown choice")
	}
}

func TestChoiceStrictnessIsMonotonic(t *testing.T) {
	order := []Profile{ProfileExtraStrict, ProfileReasonable, ProfileLessStrict, ProfileMinimal}
	for _, setting := range Catalog() {
		if setting.Kind != KindChoice {
			continue
		}
		choices := setting.Choices()
		if len(choices) < 2 {
			t.Fatalf("%s has choices %v", setting.ID, choices)
		}
		for i := 1; i < len(order); i++ {
			stricter := slices.Index(choices, mustResolve(t, &Selection{Version: SchemaVersion, Profile: order[i-1]}).Value(setting.ID))
			looser := slices.Index(choices, mustResolve(t, &Selection{Version: SchemaVersion, Profile: order[i]}).Value(setting.ID))
			if stricter < 0 || looser < 0 || stricter > looser {
				t.Errorf("%s: %s is looser than %s", setting.ID, order[i-1], order[i])
			}
		}
	}
}
