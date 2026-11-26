package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"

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
	prepare := &cobra.Command{Use: "prepare", Short: "Prepare reviewed host plans on their targets (or bind exact prepared operations) and total impact before rollout", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var req fleetPrepareFile
			if err := decodeFile(path, 12<<20, &req); err != nil {
				return displayError(err)
			}
			if (len(req.Operations) == 0) == (len(req.Requests) == 0) {
				return fmt.Errorf("--request needs either \"requests\" (host plans) or \"operations\" (exact references)")
			}
			return run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
				var b recovery.FleetBatch
				var err error
				if len(req.Requests) > 0 {
					b, err = e.PrepareRemoteBatch(cmd.Context(), req.Requests, req.Rollout)
				} else {
					b, err = e.PrepareBatch(cmd.Context(), req.Operations, req.Rollout)
				}
				return printRecovery(cmd, b, err)
			})(cmd, args)
		}}
	prepare.Flags().StringVar(&path, "request", "", `JSON object: {"requests":[{"host":..,"changes":[..],"service":..}]} or {"operations":[{"host":..,"id":..,"digest":..}]}, optionally with "rollout":{"soak_seconds":..,"health_unit":..,"health_files":true}`)
	root.AddCommand(prepare)
	diagnose := func(use, short string, verb string, nargs int) *cobra.Command {
		var lines int
		c := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(nargs),
			RunE: run(func(cmd *cobra.Command, args []string, e *recovery.Engine) error {
				c := recovery.FleetCommand{Verb: verb, Lines: lines}
				if verb == recovery.FleetDiagFingerprint {
					c.Path = args[1]
				} else {
					c.Unit = args[1]
				}
				d, err := e.FleetDiagnose(cmd.Context(), args[0], c)
				if err == nil && d.Status != recovery.FleetOK {
					err = fmt.Errorf("%s on %s %s: %s", d.Verb, d.Host, d.Status, d.Code)
				}
				return printRecovery(cmd, d, err)
			})}
		if verb == recovery.FleetDiagLogs {
			c.Flags().IntVar(&lines, "lines", 50, "Journal lines to read (1..200)")
		}
		return c
	}
	root.AddCommand(diagnose("diag-service <host> <unit>", "Show a unit's active/sub state, result and since on an enrolled host (read-only)", recovery.FleetDiagService, 2))
	root.AddCommand(diagnose("diag-logs <host> <unit>", "Show a bounded system journal tail of a unit on an enrolled host (read-only, untrusted text)", recovery.FleetDiagLogs, 2))
	root.AddCommand(diagnose("diag-fingerprint <host> <path>", "Show size, mode, mtime and SHA-256 of a file inside an enrolled host's recovery roots (never content)", recovery.FleetDiagFingerprint, 2))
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
					tool: r.fleetTool(e), args: tools.FleetArguments{Action: action, ID: args[0], Digest: b.Digest},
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
	root.AddCommand(newFleetEnrollSnippetCommand())
	return root
}

// fleetPrepareFile is the fleet prepare request file.
type fleetPrepareFile struct {
	Requests   []recovery.FleetPrepareRequest `json:"requests,omitempty"`
	Operations []recovery.FleetReference      `json:"operations,omitempty"`
	Rollout    recovery.FleetRollout          `json:"rollout,omitzero"`
}

// newFleetEnrollSnippetCommand prints the authorized_keys line enrolling a
// controller key on a target. It opens no state and contacts nothing.
func newFleetEnrollSnippetCommand() *cobra.Command {
	var from []string
	var key, binary string
	c := &cobra.Command{Use: "enroll-snippet", Short: "Print the authorized_keys line that enrols this controller's key on a target", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if key == "" {
				return fmt.Errorf("--key is required")
			}
			b, err := readBounded(key, 16<<10)
			if err != nil {
				return displayError(err)
			}
			line, err := recovery.FleetEnrollLine(binary, from, b)
			if err != nil {
				return displayError(err)
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "This line lets the controller's key open sessions on a target only to run 'cvkeharness recovery fleet-dispatch' (no shell, terminal or forwarding), and only from "+strings.Join(from, ", ")+".")
			fmt.Fprintln(cmd.ErrOrStderr(), "Append it to the authorized_keys file of the target account the fleet host entry names (usually ~/.ssh/authorized_keys) on every target host.")
			fmt.Fprintln(cmd.ErrOrStderr(), "Each target applies its own security policy to this controller's requests: denied changes are refused, and unless the target sets remote.mutations: allow every prepare, apply and recover is refused as needing local approval. With remote.mutations: allow, enrolling this key delegates every non-denied change inside the target's recovery roots and services to whoever holds it, with no approval on the target.")
			fmt.Fprintln(cmd.ErrOrStderr(), "Use a dedicated target account whose home is 0700 and outside recovery.roots: sshd runs the forced command through that account's login shell.")
			_, err = fmt.Fprintln(cmd.OutOrStdout(), line)
			return err
		}}
	c.Flags().StringSliceVar(&from, "from", nil, "Controller address(es) or CIDR block(s) the key may connect from (literal IPs only)")
	c.Flags().StringVar(&key, "key", "", "Controller public key file (OpenSSH .pub); private keys are refused")
	c.Flags().StringVar(&binary, "binary", recovery.DefaultFleetDispatcher, "Absolute path of cvkeharness on the targets")
	return c
}

// readBounded reads at most limit bytes of path.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return b, err
}
