package cmd

import (
	"github.com/spf13/cobra"

	"github.com/glebenator/cvkeharness/internal/sandbox"
)

func init() { rootCmd.AddCommand(newSandboxExecCmd()) }

// newSandboxExecCmd is the hidden Linux Tier A helper (plan 2.2, S1-11):
// sandbox.Prepare re-executes this binary as "/proc/self/exe __sandbox-exec"
// with the confinement plan on fd 3. It confines its own thread and execs
// the target, so it must stay free of side effects: no flags, no config, no
// prompts. Root persistent hooks run before it; keep them side-effect free
// too.
func newSandboxExecCmd() *cobra.Command {
	return &cobra.Command{
		Use:                sandbox.HelperArg,
		Short:              "Internal: confine and exec a Tier A command (plan on fd 3)",
		Hidden:             true,
		DisableFlagParsing: true,
		Args:               cobra.ArbitraryArgs,
		Run: func(*cobra.Command, []string) {
			sandbox.HelperMain() // execs the target or exits with HelperFailedExit
		},
	}
}
