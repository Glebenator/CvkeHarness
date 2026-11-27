// Registers a recovery calculator for exact arithmetic, unit conversion, and rounding.

package cmd

import (
	"github.com/glebenator/cvkeharness/recovery"
	"github.com/spf13/cobra"
)

func newRecoveryCalculateCommand() *cobra.Command {
	var path string
	command := &cobra.Command{Use: "calculate", Short: "Check exact arithmetic, units and integer rounding without a model", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var request recovery.Calculation
			if err := decodeFile(path, 4096, &request); err != nil {
				return displayError(err)
			}
			result, err := recovery.Calculate(request)
			return printRecovery(cmd, result, err)
		}}
	command.Flags().StringVar(&path, "request", "", "JSON calculation with explicit input/output units and rounding")
	return command
}
