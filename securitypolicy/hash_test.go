// Tests which policy changes affect the digest and which formats normalize identically.

package securitypolicy

import (
	"slices"
	"testing"
)

func sampleSelection() *Selection {
	return &Selection{
		Version:   SchemaVersion,
		Profile:   ProfileReasonable,
		Overrides: map[string]string{SettingFileDelete: "deny", SettingNetworkAccess: "allow", SettingMaxSegments: "8"},
		Lists:     map[string][]string{ListServiceAllow: {"nginx.service", "app-*.service"}, ListServiceDeny: {"sshd.service"}},
	}
}

func TestPolicyHashGolden(t *testing.T) {
	cases := map[string]struct {
		selection *Selection
		want      string
	}{
		"default": {DefaultSelection(), "c8a54ba392b2fc0169c8db4b75df9056827a89fcdec319535dd7e61e6d57d361"},
		"sample":  {sampleSelection(), "c4ff33cf8f3360f80a4d99f59afba4ca4761f64db79cc430c44183e3678fa47b"},
	}
	for name, tc := range cases {
		if got := mustResolve(t, tc.selection).Hash; got != tc.want {
			t.Errorf("%s hash = %s, want %s", name, got, tc.want)
		}
	}
}

func TestPolicyHashIgnoresCatalogueOrder(t *testing.T) {
	before := mustResolve(t, sampleSelection()).Hash
	savedSettings, savedLists, savedProfiles := settings, lists, profileOrder
	t.Cleanup(func() { settings, lists, profileOrder = savedSettings, savedLists, savedProfiles })
	settings, lists, profileOrder = slices.Clone(settings), slices.Clone(lists), slices.Clone(profileOrder)
	slices.Reverse(settings)
	slices.Reverse(lists)
	slices.Reverse(profileOrder)
	for i := range settings {
		settings[i].Label += " (renamed)"
		settings[i].Description = ""
	}
	if after := mustResolve(t, sampleSelection()).Hash; after != before {
		t.Fatalf("catalogue reordering changed the hash: %s -> %s", before, after)
	}
}

func TestPolicyHashIgnoresInsignificantForm(t *testing.T) {
	base := mustResolve(t, sampleSelection()).Hash
	cases := map[string]func(*Selection){
		"list order":       func(s *Selection) { slices.Reverse(s.Lists[ListServiceAllow]) },
		"list duplicates":  func(s *Selection) { s.Lists[ListServiceDeny] = append(s.Lists[ListServiceDeny], " sshd.service ") },
		"value case":       func(s *Selection) { s.Overrides[SettingFileDelete] = " DENY " },
		"profile spelling": func(s *Selection) { s.Profile = " Reasonable" },
		"rebuilt map": func(s *Selection) {
			s.Overrides = map[string]string{SettingMaxSegments: "8", SettingNetworkAccess: "allow", SettingFileDelete: "deny"}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			selection := sampleSelection()
			mutate(selection)
			if got := mustResolve(t, selection).Hash; got != base {
				t.Fatalf("hash changed: %s -> %s", base, got)
			}
		})
	}
	for i := 0; i < 20; i++ {
		if got := mustResolve(t, sampleSelection()).Hash; got != base {
			t.Fatalf("hash unstable across resolves: %s vs %s", base, got)
		}
	}
	if len(base) != 64 {
		t.Fatalf("hash %q is not 64 hex chars", base)
	}
}

func TestPolicyHashChangesOnAnyPolicyChange(t *testing.T) {
	cases := map[string]func(*Selection){
		"profile":                   func(s *Selection) { s.Profile = ProfileLessStrict },
		"override value":            func(s *Selection) { s.Overrides[SettingFileDelete] = "ask" },
		"override int":              func(s *Selection) { s.Overrides[SettingMaxSegments] = "9" },
		"override added":            func(s *Selection) { s.Overrides[SettingRemoteRead] = "deny" },
		"override restates default": func(s *Selection) { s.Overrides[SettingFileOverwrite] = "ask" },
		"override removed":          func(s *Selection) { delete(s.Overrides, SettingNetworkAccess) },
		"list entry added":          func(s *Selection) { s.Lists[ListServiceDeny] = append(s.Lists[ListServiceDeny], "cron.service") },
		"list entry removed":        func(s *Selection) { s.Lists[ListServiceAllow] = s.Lists[ListServiceAllow][:1] },
		"entry moved allow->deny": func(s *Selection) {
			s.Lists[ListServiceAllow] = []string{"app-*.service"}
			s.Lists[ListServiceDeny] = []string{"nginx.service", "sshd.service"}
		},
		"list removed": func(s *Selection) { delete(s.Lists, ListServiceDeny) },
		"entry split":  func(s *Selection) { s.Lists[ListServiceDeny] = []string{"sshd", ".service"} },
	}
	base := mustResolve(t, sampleSelection()).Hash
	seen := map[string]string{base: "base"}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			selection := sampleSelection()
			mutate(selection)
			got := mustResolve(t, selection).Hash
			if prior, dup := seen[got]; dup {
				t.Fatalf("hash %s collides with %s", got, prior)
			}
			seen[got] = name
		})
	}
}

func TestPolicyHashTracksBundleRevision(t *testing.T) {
	before := mustResolve(t, DefaultSelection()).Hash
	saved := bundleRevision[ProfileReasonable]
	t.Cleanup(func() { bundleRevision[ProfileReasonable] = saved })
	bundleRevision[ProfileReasonable] = saved + 1
	if after := mustResolve(t, DefaultSelection()).Hash; after == before {
		t.Fatal("a shipped-default revision bump must trip the policy hash")
	}
}

func TestComposeListsAndMemoryWriteAreOptInHashInputs(t *testing.T) {
	base := DefaultSelection()
	want := mustResolve(t, base).Hash
	for _, id := range []string{ListComposePrivileged, ListComposeHostNamespaces, ListComposeCapAdd, ListComposeHostMounts, ListComposeDevices, ListComposeProjectRoots} {
		s := base.Clone()
		s.Lists = map[string][]string{id: nil}
		if got := mustResolve(t, s).Hash; got != want {
			t.Errorf("empty list %s changed the hash to %s", id, got)
		}
		s.Lists[id] = []string{"fixture"}
		if got := mustResolve(t, s).Hash; got == want {
			t.Errorf("configured list %s did not change the hash", id)
		}
	}
	if err := base.SetOverride(SettingFileOverwrite, string(DecisionDeny)); err != nil {
		t.Fatal(err)
	}
	if got := mustResolve(t, base).Decision(SettingMemoryWrite); got != DecisionDeny {
		t.Fatalf("default memory.write = %s", got)
	}
	before := mustResolve(t, base).Hash
	if err := base.SetOverride(SettingMemoryWrite, string(DecisionAsk)); err != nil {
		t.Fatal(err)
	}
	policy := mustResolve(t, base)
	if policy.Hash == before || policy.Decision(SettingMemoryWrite) != DecisionAsk {
		t.Fatal("memory.write override did not change the policy and hash")
	}
}

func TestReviewerChangesAutoHash(t *testing.T) {
	resolve := func(profile Profile) EffectivePolicy {
		return mustResolve(t, &Selection{Version: SchemaVersion, Profile: profile})
	}
	auto := resolve(ProfileAuto)
	seen := map[string]string{auto.Hash: "no reviewer"}
	for _, identity := range []string{"main/judge/aaaaaaaaaaaa", "main/other/aaaaaaaaaaaa", "main/judge/bbbbbbbbbbbb"} {
		got := auto.WithReviewer(identity).Hash
		if prior, dup := seen[got]; dup {
			t.Errorf("%s has the same hash as %s", identity, prior)
		}
		if again := auto.WithReviewer(identity).Hash; again != got {
			t.Errorf("%s hash is unstable", identity)
		}
		seen[got] = identity
	}
	for _, profile := range profileOrder {
		if profile == ProfileAuto {
			continue
		}
		if p := resolve(profile); p.WithReviewer("main/judge/aaaaaaaaaaaa").Hash != p.Hash {
			t.Errorf("%s hash depends on the reviewer", profile)
		}
	}
}
