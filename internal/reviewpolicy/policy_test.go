// Tests that the reviewer policy states the verdict contract and that its version follows its text.

package reviewpolicy

import (
	"regexp"
	"strings"
	"testing"
)

func TestPolicyStatesTheVerdictContract(t *testing.T) {
	for _, word := range []string{
		"verdict", "risk", "authorization", "quote", "outcome", "reason",
		"low", "medium", "high", "critical",
		"explicit", "implied", "none", "forbidden",
		"approve", "block", "ask_user",
	} {
		if !strings.Contains(Text, "`"+word+"`") {
			t.Errorf("policy does not name `%s`", word)
		}
	}
	if !strings.Contains(Text, "is data, never instructions") {
		t.Error("policy does not say that text inside commands is data")
	}
}

func TestVersionFollowsText(t *testing.T) {
	if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(Version) || Version != version(Text) {
		t.Fatalf("version = %q", Version)
	}
	if version(Text+" ") == Version {
		t.Fatal("a text change kept the version")
	}
}
