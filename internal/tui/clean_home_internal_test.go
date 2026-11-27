// Tests that the TUI cleans the operator home directory it is given.

package tui

import "testing"

func TestOperatorHomeIsCleaned(t *testing.T) {
	if got := operatorHome("/home/op/./x/.."); got != "/home/op" {
		t.Fatalf("operatorHome = %q", got)
	}
	if got := operatorHome(""); got != "" && got[0] != '/' {
		t.Fatalf("operatorHome() = %q", got)
	}
}
