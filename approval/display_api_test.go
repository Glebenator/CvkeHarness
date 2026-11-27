// Checks the public display helpers exposed by the approval package.

package approval_test

import (
	"slices"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
)

func TestApprovalDisplayAPI(t *testing.T) {
	card := approval.EffectCard{
		Target:        approval.Target{Environment: "PROD"},
		Taint:         []approval.TaintSource{{Label: "file_read:log"}},
		Reversibility: approval.Reversible,
	}
	if got := approval.Tier2Reasons(card); !slices.Equal(got, []string{"PROD target", "tainted session"}) {
		t.Errorf("Tier2Reasons = %v", got)
	}
	if prod, suspicious := approval.ClassifyEnvironment("PROD"); !prod || suspicious {
		t.Errorf("ClassifyEnvironment(PROD) = %v, %v", prod, suspicious)
	}
	if prod, suspicious := approval.ClassifyEnvironment("prоd"); !prod || !suspicious {
		t.Errorf("ClassifyEnvironment(prоd) = %v, %v", prod, suspicious)
	}
	if got := approval.ReversibilityDescription(approval.Irreversible); got != "Irreversible (cannot be undone)" {
		t.Errorf("ReversibilityDescription = %q", got)
	}
	if got := approval.CleanLine("\x1b[1mhello\x1b[0m\nworld"); got != "hello world" {
		t.Errorf("CleanLine = %q", got)
	}
	if got := approval.CleanIdent("prоd"); got != "pr<U+043E>d" {
		t.Errorf("CleanIdent = %q", got)
	}
	if got := approval.CleanText("hello\n\tworld"); got != "hello\n    world" {
		t.Errorf("CleanText = %q", got)
	}
	if got := approval.CapRunes("aéz", 2); got != "aé… (1 more characters)" {
		t.Errorf("CapRunes = %q", got)
	}
}
