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
		Short: "Inspect and migrate CvkeHarness configuration",
		Long:  "Inspect ~/.cvkeharness/config.yaml, show its path, or migrate a v1 config and inline secrets to v2 secret_ref storage.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	cfgCmd.AddCommand(
		newConfigPathCmd(),
		newConfigShowCmd(),
		newConfigMigrateSecretsCmd(),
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
			policy, err := cfg.EffectiveSecurity()
			if err != nil {
				return err
			}
			for _, notice := range policy.Deprecations() {
				fmt.Fprintf(cmd.ErrOrStderr(), "Notice: security.%s (%s -> %s): %s\n",
					termui.SanitizeLine(notice.Field),
					termui.SanitizeLine(notice.From),
					termui.SanitizeLine(notice.To),
					termui.SanitizeLine(notice.Message),
				)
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

func newConfigMigrateSecretsCmd() *cobra.Command {
	var useEnv bool

	cmd := &cobra.Command{
		Use:   "migrate-secrets",
		Short: "Migrate a v1 config and inline secrets to v2 secret_ref storage",
		Long: `Migrate ~/.cvkeharness/config.yaml from v1 to v2:
  - Moves inline API keys to 0600 files under ~/.cvkeharness/secrets/ referenced via file:// (or env:// with --env)
  - Collapses v1's 8 model roles into Primary + Fast
  - Migrates legacy security settings via securitypolicy
  - Tightens directory/file permissions to 0700/0600 and writes a 0600 timestamped backup
  - Lists every v1 setting that has no place in v2

Nothing is changed until the whole migration validates; existing secret files
are never overwritten. Idempotent: safe to run more than once.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := config.Dir()
			if err != nil {
				return err
			}
			report, err := config.MigrateSecrets(dir, config.MigrateOptions{UseEnv: useEnv})
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), termui.Sanitize(report.FormatSummary()))
			return err
		},
	}
	cmd.Flags().BoolVar(&useEnv, "env", false, "rewrite inline secrets to env:// references instead of ~/.cvkeharness/secrets/ files")
	return cmd
}
