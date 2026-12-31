// Defines the root command and executes the selected command.

package cmd

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "cvkeharness",
	Short: "CvkeHarness is a local-first operations agent",
	Long: `CvkeHarness runs DevOps and shell tools for an LLM agent under an immutable
security policy, OS-backed confinement for reads, and explicit human approval
for mutations.`,
	SilenceUsage:  true,
	SilenceErrors: true,
	Args:          cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return cmd.Help()
	},
}

func Execute() int {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(rootCmd.ErrOrStderr(), "Error:", safeText(err.Error()))
		var coded interface{ ExitCode() int }
		if errors.As(err, &coded) {
			return coded.ExitCode()
		}
		return 1
	}
	return 0
}
