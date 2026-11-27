package tui

import (
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// TestInspectCardMatchesApprovalExports pins the TUI card metadata to the
// approval package's own display helpers, so the modal can never explain a
// Tier 2 card differently from the CLI card.
func TestInspectCardMatchesApprovalExports(t *testing.T) {
	cards := map[string]approval.EffectCard{
		"tier1": {
			Target:        approval.Target{Host: "web-1", Environment: "staging"},
			Reversibility: approval.Reversible, Tier: approval.Tier1,
			Effects: []sp.Effect{{Setting: sp.SettingServiceChanges}},
		},
		"prod-irreversible": {
			Target:        approval.Target{Host: "db-1", Environment: "PROD"},
			Reversibility: approval.Irreversible, Tier: approval.Tier1,
			Changes: []approval.Change{{Action: "delete", Subject: "/var/lib/x"}},
		},
		"suspicious-tainted": {
			Target:        approval.Target{Host: "h", Environment: "pr​od"},
			Reversibility: approval.Recoverable,
			Taint:         []approval.TaintSource{{Label: "web page"}},
			Changes:       []approval.Change{{Action: "write", Stateful: true}},
		},
		"policy-escalated": {
			Target:        approval.Target{Host: "h", Environment: "dev"},
			Reversibility: approval.Reversible, Tier: approval.Tier2,
		},
	}
	for name, card := range cards {
		t.Run(name, func(t *testing.T) {
			meta := inspectCard(card)
			if meta.tier != approval.EffectiveTier(card) {
				t.Fatalf("tier = %v, want %v", meta.tier, approval.EffectiveTier(card))
			}
			wantReasons := ""
			if meta.tier == approval.Tier2 {
				wantReasons = strings.Join(approval.Tier2Reasons(card), ", ")
			}
			if meta.tier2Reasons != wantReasons {
				t.Fatalf("tier2Reasons = %q, want %q", meta.tier2Reasons, wantReasons)
			}
			if want := approval.ReversibilityDescription(card.Reversibility); meta.reversibility != want {
				t.Fatalf("reversibility = %q, want %q", meta.reversibility, want)
			}
			prod, susp := approval.ClassifyEnvironment(card.Target.Environment)
			if meta.prod != prod || meta.suspEnv != susp {
				t.Fatalf("prod/suspicious = %v/%v, want %v/%v", meta.prod, meta.suspEnv, prod, susp)
			}
		})
	}
}

// TestCardFieldsUseApprovalSanitizers checks the TUI field renderers are the
// approval package's, including the hidden-character and confusable reveal.
func TestCardFieldsUseApprovalSanitizers(t *testing.T) {
	for _, in := range []string{"plain", "a​b", "\x1b[31mred\x1b[0m", "раypal", "tab\there", strings.Repeat("x", 300)} {
		if got, want := cardLine(in, 240), approval.CapRunes(approval.CleanLine(in), 240); got != want {
			t.Errorf("cardLine(%q) = %q, want %q", in, got, want)
		}
		if got, want := cardIdent(in, 240), approval.CapRunes(approval.CleanIdent(in), 240); got != want {
			t.Errorf("cardIdent(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cardBlock(" \n\t\n", 100); got != "" {
		t.Errorf("blank block = %q, want empty", got)
	}
}
