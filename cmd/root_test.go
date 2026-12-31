// Tests version output and how the root command handles unknown commands.

package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetArgs([]string{"version"})
	t.Cleanup(func() { rootCmd.SetArgs(nil); rootCmd.SetOut(nil) })
	if code := Execute(); code != 0 {
		t.Fatalf("Execute() = %d, want 0", code)
	}
	if !strings.HasPrefix(out.String(), "cvkeharness "+version) {
		t.Fatalf("version output = %q", out.String())
	}
}

func TestUnknownCommandFails(t *testing.T) {
	rootCmd.SetArgs([]string{"definitely-not-a-command"})
	rootCmd.SetErr(&bytes.Buffer{})
	t.Cleanup(func() { rootCmd.SetArgs(nil); rootCmd.SetErr(nil) })
	if code := Execute(); code == 0 {
		t.Fatal("unknown command exited 0")
	}
}
