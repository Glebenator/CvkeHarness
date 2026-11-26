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

// Execute runs the command tree and returns the process exit code: 0, 1,
// or the code an error carries through an ExitCode() int method.
func Execute() int {
	if err := rootCmd.Execute(); err != nil {
		// Errors can carry model, provider or file text: they go through
		// the same masking and sanitizing as everything else printed.
		fmt.Fprintln(rootCmd.ErrOrStderr(), "Error:", safeText(err.Error()))
		var coded interface{ ExitCode() int }
		if errors.As(err, &coded) {
			return coded.ExitCode()
		}
		return 1
	}
	return 0
}
