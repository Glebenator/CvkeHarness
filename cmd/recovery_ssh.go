// Registers SSH recovery commands and builds their process runner.

package cmd

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/glebenator/cvkeharness/recovery"
	"github.com/glebenator/cvkeharness/tools"
	"github.com/spf13/cobra"
)

type recoveryRunner func(func(*cobra.Command, []string, *recovery.Engine) error) func(*cobra.Command, []string) error

func newRecoverySSHCommand(r *recoveryCLI, run recoveryRunner) *cobra.Command {
	root := &cobra.Command{Use: "ssh", Short: "Manage guarded SSH port changes and target-local supervision", Args: cobra.NoArgs}
	root.AddCommand(&cobra.Command{Use: "services", Short: "List operator-defined managed SSH instances", Args: cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
			return printRecovery(cmd, e.SSHServices(), nil)
		})})
	var spec string
	supervise := &cobra.Command{Use: "supervise", Short: "Run one dedicated sshd and its persistent recovery watchdog under an init manager", Args: cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
			service, err := e.LoadSSHServiceSpec(spec)
			if err != nil {
				return displayError(err)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return displayError(e.SuperviseSSH(ctx, service))
		})}
	supervise.Flags().StringVar(&spec, "spec", "", "Private root-owned JSON service specification inside the state directory")
	_ = supervise.MarkFlagRequired("spec")
	root.AddCommand(supervise)
	var confirm string
	confirmCmd := &cobra.Command{Use: "confirm <operation-id>", Short: "Commit only through a fresh authenticated SSH connection to the proposed port", Args: cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, args []string, e *recovery.Engine) error {
			op, err := e.Inspect(cmd.Context(), args[0])
			if err != nil {
				return printRecovery(cmd, nil, err)
			}
			err = r.authorize(cmd, authorization{
				tool: r.manageTool(e), args: tools.RecoveryArguments{Action: "confirm_ssh", ID: args[0], Digest: op.Digest},
				card: tools.RecoveryCard("confirm_ssh", op), digest: op.Digest, confirm: confirm, checkPolicy: true, auditRequired: true,
			})
			if err != nil {
				return displayError(err)
			}
			op, err = e.ConfirmSSH(cmd.Context(), args[0], op.Digest)
			r.outcome(cmd, tools.RecoveryManageName, "confirm_ssh", op.ID, op.Status, err)
			return printRecovery(cmd, op, err)
		})}
	confirmCmd.Flags().StringVar(&confirm, "confirm", "", "Exact reviewed SSH operation digest")
	root.AddCommand(confirmCmd)
	return root
}
