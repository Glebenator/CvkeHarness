package securitypolicy

import (
	"fmt"
	"slices"
	"strings"
)

// Legacy v1 values that Migrate rewrites.
const (
	legacyDecisionLLMReview = "llm_review"
	legacyProfileYOLO       = "yolo"
)

// Deprecation reports one legacy value rewritten by Migrate. It is returned
// for the caller to surface; this package never prints.
type Deprecation struct {
	// Field is "profile" or the setting ID whose value was rewritten.
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
	// Message is operator-facing text explaining the rewrite.
	Message string `json:"message"`
}

// judgeStricterThanAdvisor lists the settings where the v1 llm_judge bundle
// (llm_review: judge then human) was stricter than reasonable/llm_advisor
// (allow). Migration pins them to ask so moving off the judge never loosens
// an operator's policy.
var judgeStricterThanAdvisor = []string{SettingFileCreate, SettingFileAppend}

// Migrate rewrites a v1 selection into the current schema in place and
// returns what it changed, ordered deterministically. It never loosens a
// decision:
//
//   - profile llm_judge becomes llm_advisor; settings the judge gated but the
//     advisor allows are pinned to ask unless the operator overrode them;
//   - override value llm_review becomes ask (the v1 judge never auto-allowed;
//     the advisor is advisory only, so a human decides);
//   - profile yolo, which disabled path protections, becomes minimal;
//   - versions 0 and 1 become SchemaVersion.
//
// For a legacy selection (version 0 or 1, or a v1-only profile name) it also
// pins the settings whose v2 meaning would otherwise be looser than what v1
// enforced; see pinLegacyRemoteRead and pinLegacyApprovalReuse.
//
// Unknown values are left for Validate to reject.
func (s *Selection) Migrate() []Deprecation {
	if s == nil {
		return nil
	}
	var notices []Deprecation
	original := normalizeProfile(s.Profile)
	legacy := s.Version == 0 || s.Version == 1 || original == ProfileLLMJudge || original == legacyProfileYOLO
	if s.Version == 0 || s.Version == 1 {
		s.Version = SchemaVersion
	}
	switch original {
	case ProfileLLMJudge:
		s.Profile = ProfileLLMAdvisor
		notices = append(notices, Deprecation{
			Field: "profile", From: string(ProfileLLMJudge), To: string(ProfileLLMAdvisor),
			Message: "the llm_judge profile is deprecated; it now loads as llm_advisor, where the advisor model only explains and a human always decides",
		})
		for _, id := range judgeStricterThanAdvisor {
			if _, set := s.Overrides[id]; set {
				continue
			}
			s.setOverride(id, string(DecisionAsk))
			notices = append(notices, Deprecation{
				Field: id, From: legacyDecisionLLMReview, To: string(DecisionAsk),
				Message: fmt.Sprintf("%s was gated under llm_judge; pinned to ask so the migration does not loosen it", id),
			})
		}
	case legacyProfileYOLO:
		s.Profile = ProfileMinimal
		notices = append(notices, Deprecation{
			Field: "profile", From: legacyProfileYOLO, To: string(ProfileMinimal),
			Message: "the yolo profile was removed; it now loads as minimal, which keeps critical-path and credential protection",
		})
	}
	ids := make([]string, 0, len(s.Overrides))
	for id := range s.Overrides {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	rewroteReview := false
	for _, id := range ids {
		if strings.ToLower(strings.TrimSpace(s.Overrides[id])) != legacyDecisionLLMReview {
			continue
		}
		s.Overrides[id] = string(DecisionAsk)
		rewroteReview = true
		notices = append(notices, Deprecation{
			Field: id, From: legacyDecisionLLMReview, To: string(DecisionAsk),
			Message: fmt.Sprintf("%s: llm_review is deprecated and now loads as ask; enable the llm_advisor profile for advice on approvals", id),
		})
	}
	if legacy {
		values, ok := bundleValues()[normalizeProfile(s.Profile)]
		if !ok {
			return notices // unknown profile: Validate rejects it
		}
		if notice, pinned := s.pinLegacyRemoteRead(values); pinned {
			notices = append(notices, notice)
		}
		// v1's llm_judge and less_strict bundles gated with llm_review.
		reviewGated := rewroteReview || original == ProfileLLMJudge || original == ProfileLessStrict
		if notice, pinned := s.pinLegacyApprovalReuse(values, reviewGated, original == legacyProfileYOLO); pinned {
			notices = append(notices, notice)
		}
	}
	return notices
}

// pinLegacyRemoteRead keeps remote reads at least as strict as v1. v1 had no
// remote.read: every ssh command was network.outbound and, with a remote
// command, also remote.mutations. remote.read is therefore pinned to the
// stricter of those two effective decisions when that is stricter than the
// profile default. An explicit remote.read override is kept.
func (s *Selection) pinLegacyRemoteRead(values map[string]string) (Deprecation, bool) {
	if _, set := s.Overrides[SettingRemoteRead]; set {
		return Deprecation{}, false
	}
	strictest := s.legacyDecision(values, SettingNetworkAccess)
	if mutation := s.legacyDecision(values, SettingRemoteMutation); mutation.rank() > strictest.rank() {
		strictest = mutation
	}
	if strictest.rank() <= Decision(values[SettingRemoteRead]).rank() {
		return Deprecation{}, false
	}
	if !strictest.Valid() {
		strictest = DecisionDeny // Validate rejects the source value anyway
	}
	s.setOverride(SettingRemoteRead, string(strictest))
	return Deprecation{
		Field: SettingRemoteRead, From: values[SettingRemoteRead], To: string(strictest),
		Message: fmt.Sprintf("remote.read is new in v2; v1 gated SSH reads through %s and %s, so it is pinned to %s to keep that behaviour", SettingNetworkAccess, SettingRemoteMutation, strictest),
	}, true
}

// pinLegacyApprovalReuse ensures no migrated selection gains session approval
// reuse it did not have in v1. v1 reused approvals only for plain ask
// decisions, never for llm_review ones, and yolo shipped with reuse off. One
// bool cannot express "reuse for ask but not for former llm_review", so when
// migration turned any llm_review into ask, reuse is turned off for the whole
// selection, even over an explicit true (v1 did not honour it for those
// effects). For yolo only the shipped default is pinned: an explicit true
// already applied in v1.
func (s *Selection) pinLegacyApprovalReuse(values map[string]string, reviewGated, yolo bool) (Deprecation, bool) {
	current, explicit := s.Overrides[SettingRememberApprovals]
	if explicit {
		current = strings.ToLower(strings.TrimSpace(current))
	} else {
		current = values[SettingRememberApprovals]
	}
	if current != "true" || !(reviewGated || (yolo && !explicit)) {
		return Deprecation{}, false
	}
	s.setOverride(SettingRememberApprovals, "false")
	reason := "v1 never reused approvals for llm_review decisions, which now load as ask"
	if !reviewGated {
		reason = "the v1 yolo profile did not reuse approvals"
	}
	return Deprecation{
		Field: SettingRememberApprovals, From: current, To: "false",
		Message: fmt.Sprintf("%s; %s is pinned to false so the migration does not broaden approval reuse", reason, SettingRememberApprovals),
	}, true
}

// legacyDecision is a decision setting's value as Migrate sees it: the
// operator override if present, else the profile default.
func (s *Selection) legacyDecision(values map[string]string, id string) Decision {
	if value, ok := s.Overrides[id]; ok {
		return Decision(strings.ToLower(strings.TrimSpace(value)))
	}
	return Decision(values[id])
}

func (s *Selection) setOverride(id, value string) {
	if s.Overrides == nil {
		s.Overrides = make(map[string]string)
	}
	s.Overrides[id] = value
}

func normalizeProfile(profile Profile) Profile {
	return Profile(strings.ToLower(strings.TrimSpace(string(profile))))
}
