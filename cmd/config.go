// Registers the commands that locate, display, and initialize configuration.

package cmd

import (
	"fmt"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(newConfigCmd())
}

func newConfigCmd() *cobra.Command {
	cfgCmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect or initialize CvkeHarness configuration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	cfgCmd.AddCommand(
		newConfigPathCmd(),
		newConfigShowCmd(),
		newConfigInitCmd(),
	)
	return cfgCmd
}

func newConfigPathCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "path",
		Short: "Print the path to ~/.cvkeharness/config.yaml",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := config.Path()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), p)
			return err
		},
	}
}

func newConfigShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Print the validated configuration with secret values masked",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			for _, warning := range cfg.EnvPassthroughWarnings() {
				fmt.Fprintf(cmd.ErrOrStderr(), "Warning: env_passthrough %s\n", termui.SanitizeLine(warning))
			}
			masked, err := cfg.MaskedYAML()
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), termui.Sanitize(string(masked)))
			return err
		},
	}
}

func newConfigInitCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Create a starter configuration at ~/.cvkeharness/config.yaml",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := config.Init()
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), termui.SanitizeLine(path)); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.ErrOrStderr(), "Next: set connections.main and models.primary in this file, then run cvkeharness doctor.")
			return err
		},
	}
}
