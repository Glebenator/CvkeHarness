// Tests that the TUI cleans the operator home directory it is given.

package tui

import (
	"runtime"
	"testing"
)

func TestOperatorHomeIsCleaned(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the paths are POSIX paths")
	}
	if got := operatorHome("/home/op/./x/.."); got != "/home/op" {
		t.Fatalf("operatorHome = %q", got)
	}
	if got := operatorHome(""); got != "" && got[0] != '/' {
		t.Fatalf("operatorHome() = %q", got)
	}
}
