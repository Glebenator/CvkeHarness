// Registers the internal command used to launch sandboxed processes.

package cmd

import (
	"github.com/spf13/cobra"

	"github.com/glebenator/cvkeharness/internal/sandbox"
)

func init() { rootCmd.AddCommand(newSandboxExecCmd()) }

func newSandboxExecCmd() *cobra.Command {
	return &cobra.Command{
		Use:                sandbox.HelperArg,
		Short:              "Internal: confine and exec a Tier A command (plan on fd 3)",
		Hidden:             true,
		DisableFlagParsing: true,
		Args:               cobra.ArbitraryArgs,
		Run: func(*cobra.Command, []string) {
			sandbox.HelperMain()
		},
	}
}
