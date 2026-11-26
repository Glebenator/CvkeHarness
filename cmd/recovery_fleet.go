package cmd

import (
	"github.com/glebenator/cvkeharness/recovery"
	"github.com/glebenator/cvkeharness/tools"
	"github.com/spf13/cobra"
)

func newRecoveryFleetCommand(r *recoveryCLI, run recoveryRunner) *cobra.Command {
	root := &cobra.Command{Use: "fleet", Short: "Inspect and execute exact bounded batches through enrolled target-side executors", Args: cobra.NoArgs}
	root.AddCommand(&cobra.Command{Use: "hosts", Short: "List operator-enrolled fleet hosts", Args: cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
			return printRecovery(cmd, e.FleetHosts(), nil)
		})})
	root.AddCommand(&cobra.Command{Use: "list", Short: "List recorded fleet batches", Args: cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
			b, err := e.ListBatches(cmd.Context())
			return printRecovery(cmd, b, err)
		})})
	var path string
	prepare := &cobra.Command{Use: "prepare", Short: "Bind exact already-prepared operations and total impact before rollout", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var refs []recovery.FleetReference
			if err := decodeFile(path, 64<<10, &refs); err != nil {
				return displayError(err)
			}
			return run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
				b, err := e.PrepareBatch(cmd.Context(), refs)
				return printRecovery(cmd, b, err)
			})(cmd, args)
		}}
	prepare.Flags().StringVar(&path, "request", "", "JSON array of exact host/id/digest references")
	root.AddCommand(prepare)
	root.AddCommand(&cobra.Command{Use: "inspect <batch-id>", Short: "Show a saved batch without contacting targets", Args: cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, args []string, e *recovery.Engine) error {
			b, err := e.InspectBatch(cmd.Context(), args[0])
			return printRecovery(cmd, b, err)
		})})
	root.AddCommand(&cobra.Command{Use: "reconcile <batch-id>", Short: "Inspect dispatched targets; never resumes a rollout", Args: cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, args []string, e *recovery.Engine) error {
			b, err := e.ReconcileBatch(cmd.Context(), args[0])
			return printRecovery(cmd, b, err)
		})})
	for _, action := range []string{"apply", "recover"} {
		var confirm string
		c := &cobra.Command{Use: action + " <batch-id>", Short: map[string]string{"apply": "Dispatch a reviewed batch serially (approve its card, or pass --confirm <digest>)", "recover": "Restore dispatched targets in reverse order (approve its card, or pass --confirm <digest>)"}[action], Args: cobra.ExactArgs(1),
			RunE: run(func(cmd *cobra.Command, args []string, e *recovery.Engine) error {
				b, err := e.InspectBatch(cmd.Context(), args[0])
				if err != nil {
					return printRecovery(cmd, nil, err)
				}
				err = r.authorize(cmd, authorization{
					tool: &tools.RecoveryFleetTool{}, args: tools.FleetArguments{Action: action, ID: args[0], Digest: b.Digest},
					card: tools.FleetCard(action, b), digest: b.Digest, confirm: confirm,
					checkPolicy: action == "apply", auditRequired: action == "apply",
				})
				if err != nil {
					return displayError(err)
				}
				if action == "apply" {
					b, err = e.ApplyBatch(cmd.Context(), args[0], b.Digest)
				} else {
					b, err = e.RecoverBatch(cmd.Context(), args[0], b.Digest)
				}
				r.outcome(cmd, tools.RecoveryFleetName, action, b.ID, b.Status, err)
				return printRecovery(cmd, b, err)
			})}
		c.Flags().StringVar(&confirm, "confirm", "", "Exact reviewed batch digest; authorizes bounded dispatch")
		root.AddCommand(c)
	}
	return root
}
