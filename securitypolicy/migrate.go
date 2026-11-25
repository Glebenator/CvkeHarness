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
// Unknown values are left for Validate to reject.
func (s *Selection) Migrate() []Deprecation {
	if s == nil {
		return nil
	}
	var notices []Deprecation
	if s.Version == 0 || s.Version == 1 {
		s.Version = SchemaVersion
	}
	switch Profile(strings.ToLower(strings.TrimSpace(string(s.Profile)))) {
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
			if s.Overrides == nil {
				s.Overrides = make(map[string]string)
			}
			s.Overrides[id] = string(DecisionAsk)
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
	for _, id := range ids {
		if strings.ToLower(strings.TrimSpace(s.Overrides[id])) != legacyDecisionLLMReview {
			continue
		}
		s.Overrides[id] = string(DecisionAsk)
		notices = append(notices, Deprecation{
			Field: id, From: legacyDecisionLLMReview, To: string(DecisionAsk),
			Message: fmt.Sprintf("%s: llm_review is deprecated and now loads as ask; enable the llm_advisor profile for advice on approvals", id),
		})
	}
	return notices
}
