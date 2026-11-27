package cmd

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/shell"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/systemcron"
	"github.com/glebenator/cvkeharness/tools"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newCronCommand(defaultCronOpener)) }

type cronRuntime struct {
	client              *systemcron.Client
	auth                authority.Authority
	broker              approval.Broker
	host, home, workDir string
	isRoot              bool
	closeFn             func()
}

type cronOpener func(*cobra.Command) (*cronRuntime, error)

func defaultCronOpener(cmd *cobra.Command) (*cronRuntime, error) {
	offline, _ := cmd.Flags().GetBool("offline")
	if offline {
		client, err := systemcron.New(systemcron.Config{})
		if err != nil {
			return nil, err
		}
		fmt.Fprintln(cmd.ErrOrStderr(), "Reading the crontab offline without loading the harness config.")
		return &cronRuntime{client: client, closeFn: func() {}}, nil
	}
	// Reads can skip a broken config; say how.
	offlineHint := func(err error) error {
		if cmd.Flags().Lookup("offline") == nil {
			return err
		}
		return fmt.Errorf("%w; or read without it: cvkeharness cron %s --offline", err, cmd.Name())
	}
	cfg, err := config.Load()
	if err != nil {
		return nil, offlineHint(err)
	}
	policy, err := cfg.EffectiveSecurity()
	if err != nil {
		return nil, offlineHint(fmt.Errorf("security policy: %w", err))
	}
	dir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	db, err := state.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		return nil, fmt.Errorf("open state: %w", err)
	}
	auth, err := authority.New(cmd.Context(), db, authority.Options{Policy: policy, ResolveSecret: cfg.SecretResolver().ResolveSecret})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("authority: %w", err)
	}
	client, err := systemcron.New(systemcron.Config{StateDir: dir, Env: proc.EnvOptions{Scrub: slices.Clone(cfg.ReferencedEnvVars())}})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	home, _ := osroot.Home()
	wd, _ := os.Getwd()
	host, _ := os.Hostname()
	return &cronRuntime{client, auth, nil, cmp.Or(host, "localhost"), home, wd, os.Geteuid() == 0, func() { _ = db.Close() }}, nil
}

func newCronCommand(open cronOpener) *cobra.Command {
	root := &cobra.Command{Use: "cron", Short: "Manage the current user's OS crontab",
		Long: "Manage the current user's OS crontab. Harness writers serialize installation. " +
			"If the final read detects an external edit since review, the harness refuses installation without merging. " +
			"Other programs can still write between that read and installation.", Args: cobra.NoArgs}

	var listJSON, includeUnmanaged bool
	listCmd := &cobra.Command{Use: "list", Short: "List current-user crontab entries", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		rt, err := open(cmd)
		if err != nil {
			return err
		}
		defer rt.closeFn()
		snap, err := rt.client.Read(cmd.Context())
		if err != nil {
			return err
		}
		if listJSON {
			return encodeIndentedJSON(cmd, tools.BuildCronList(snap, includeUnmanaged))
		}
		tab := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
		fmt.Fprintln(tab, "ID\tNAME\tLINE\tSCHEDULE\tCOMMAND")
		for _, e := range snap.Entries {
			if e.Managed {
				v := tools.MaskCronEntry(e)
				fmt.Fprintf(tab, "%s\t%s\t%d\t%s (%s)\t%s\n", v.ID, v.Name, v.Line, v.Schedule, v.SchedulePlain, v.Command)
			}
		}
		_ = tab.Flush()
		fmt.Fprintf(cmd.OutOrStdout(), "Unmanaged lines: %d | Digest: %s\n", len(snap.UnmanagedLines), snap.Digest)
		if includeUnmanaged {
			for _, l := range snap.UnmanagedLines {
				fmt.Fprintf(cmd.OutOrStdout(), "  %d: %s\n", l.Line, safeLine(l.Text))
			}
		}
		return nil
	}}
	listCmd.Flags().Bool("offline", false, "Read crontab without loading the harness config")
	listCmd.Flags().BoolVar(&listJSON, "json", false, "Output JSON")
	listCmd.Flags().BoolVar(&includeUnmanaged, "include-unmanaged", false, "Include masked unmanaged crontab lines")

	var showTarget systemcron.Target
	var showJSON bool
	showCmd := &cobra.Command{Use: "show", Short: "Show one crontab entry by id, hash, or 1-based line + digest", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		rt, err := open(cmd)
		if err != nil {
			return err
		}
		defer rt.closeFn()
		snap, err := rt.client.Read(cmd.Context())
		if err != nil {
			return err
		}
		entry, err := systemcron.ResolveTarget(snap, showTarget)
		if err != nil {
			return err
		}
		v := tools.MaskCronEntry(entry)
		if showJSON {
			return encodeIndentedJSON(cmd, map[string]any{"entry": v, "crontab_digest": snap.Digest})
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "ID:       %s\nName:     %s\nLine:     %d\nManaged:  %v\nSchedule: %s (%s)\nCommand:  %s\nHash:     %s\nDigest:   %s\n",
			cmp.Or(v.ID, "-"), cmp.Or(v.Name, "-"), v.Line, v.Managed, v.Schedule, v.SchedulePlain, v.Command, v.Hash, snap.Digest)
		return err
	}}
	addTargetFlags(showCmd, &showTarget)
	showCmd.Flags().Bool("offline", false, "Read crontab without loading the harness config")
	showCmd.Flags().BoolVar(&showJSON, "json", false, "Output JSON")

	var addName, addSched, addCmdStr string
	addCmd := &cobra.Command{Use: "add", Short: "Add a managed entry to the current user's crontab", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return runCronMutation(cmd, open, "add", addName, addCmdStr, func(ctx context.Context, rt *cronRuntime) (systemcron.Plan, error) {
			return rt.client.PrepareAdd(ctx, addName, addSched, addCmdStr)
		})
	}}
	addCmd.Flags().StringVar(&addName, "name", "", "Entry name (3-64 ASCII chars)")
	addCmd.Flags().StringVar(&addSched, "schedule", "", "5-field cron schedule or @hourly/@daily/@weekly/@monthly/@yearly")
	addCmd.Flags().StringVar(&addCmdStr, "command", "", "Single-line command (escape literal '%' as '\\%')")

	var updTarget systemcron.Target
	var updName, updSched, updCmdStr string
	updateCmd := &cobra.Command{Use: "update", Short: "Update an existing crontab entry", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return runCronMutation(cmd, open, "update", updName, updCmdStr, func(ctx context.Context, rt *cronRuntime) (systemcron.Plan, error) {
			return rt.client.PrepareUpdate(ctx, updTarget, updSched, updCmdStr, updName)
		})
	}}
	addTargetFlags(updateCmd, &updTarget)
	updateCmd.Flags().StringVar(&updName, "name", "", "New entry name (managed entries only)")
	updateCmd.Flags().StringVar(&updSched, "schedule", "", "New cron schedule")
	updateCmd.Flags().StringVar(&updCmdStr, "command", "", "New single-line command")

	var remTarget systemcron.Target
	removeCmd := &cobra.Command{Use: "remove", Short: "Remove a crontab entry", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return runCronMutation(cmd, open, "remove", "", "", func(ctx context.Context, rt *cronRuntime) (systemcron.Plan, error) {
			return rt.client.PrepareRemove(ctx, remTarget)
		})
	}}
	addTargetFlags(removeCmd, &remTarget)

	root.AddCommand(listCmd, showCmd, addCmd, updateCmd, removeCmd)
	return root
}

func addTargetFlags(cmd *cobra.Command, t *systemcron.Target) {
	cmd.Flags().StringVar(&t.ID, "id", "", "Full 12-hex managed entry ID")
	cmd.Flags().StringVar(&t.Hash, "hash", "", "Entry SHA-256 hash (8-64 hex)")
	cmd.Flags().IntVar(&t.Line, "line", 0, "1-based line number of entry command line (requires --digest)")
	cmd.Flags().StringVar(&t.CrontabDigest, "digest", "", "Current crontab SHA-256 digest (required with --line)")
}

func runCronMutation(cmd *cobra.Command, open cronOpener, action, hintName, cmdStr string, prepare func(context.Context, *cronRuntime) (systemcron.Plan, error)) error {
	rt, err := open(cmd)
	if err != nil {
		return err
	}
	defer rt.closeFn()
	ctx, policy := cmd.Context(), rt.auth.Policy()
	warnAudit := func(err error) {
		if err != nil {
			fmt.Fprintln(cmd.ErrOrStderr(), "warning: audit event not recorded:", safeLine(err.Error()))
		}
	}
	shellOpts := shell.Options{Dir: rt.workDir, Home: rt.home, Protected: protected.New(rt.home)}
	// Classify before reading crontab so policy-denied commands refuse without spawning a process.
	effects, reasons, denyErr := tools.ClassifySystemCron(policy, shellOpts, action, cmp.Or(hintName, "crontab"), cmdStr, rt.isRoot)
	if denyErr != nil {
		warnAudit(rt.auth.Audit(context.WithoutCancel(ctx), authority.AuditEvent{Kind: authority.AuditToolDenied, ActionKind: tools.SystemCronManageName, Target: safeLine(cmp.Or(hintName, "crontab")), Decision: string(sp.DecisionDeny), Reason: safeLine(denyErr.Error())}))
		return denyErr
	}
	if verdict := policy.Evaluate(effects); verdict.Decision == sp.DecisionDeny {
		why := cmp.Or(safeLine(strings.Join(verdict.Reasons, "; ")), "policy denies crontab mutation")
		warnAudit(rt.auth.Audit(context.WithoutCancel(ctx), authority.AuditEvent{Kind: authority.AuditToolDenied, ActionKind: tools.SystemCronManageName, Target: safeLine(cmp.Or(hintName, "crontab")), Decision: string(sp.DecisionDeny), Reason: why}))
		return errors.New(why)
	}
	plan, err := prepare(ctx, rt)
	if err != nil {
		return err
	}
	subject := cmp.Or(plan.Entry.Name, plan.Previous.Name, plan.Entry.ID, plan.Previous.ID, fmt.Sprintf("line-%d", cmp.Or(plan.Entry.Line, plan.Previous.Line)))
	effects[0].Target = subject
	card := tools.SystemCronCard(plan, effects, reasons, rt.host, rt.isRoot)
	broker := rt.broker
	if broker == nil {
		broker = approval.NewCLIBroker(cmd.InOrStdin(), cmd.ErrOrStderr())
	}
	var rid [8]byte
	_, _ = rand.Read(rid[:])
	dec, err := broker.Decide(ctx, approval.Request{ID: hex.EncodeToString(rid[:]), Card: card, Reason: cmp.Or(strings.Join(policy.Evaluate(effects).Reasons, "; "), "crontab mutation"), ExpiresAt: time.Now().Add(5 * time.Minute)})
	auditErr := rt.auth.Audit(context.WithoutCancel(ctx), authority.AuditEvent{
		Kind: authority.AuditApprovalDecided, ActionKind: tools.SystemCronManageName, Target: subject,
		Decision: string(dec.Outcome), Reason: safeLine(cmp.Or(dec.Note, plan.Action)), Tier: dec.Tier.String(), Channel: dec.Channel,
	})
	if err != nil || dec.Outcome != approval.Approved {
		warnAudit(auditErr)
	}
	if err != nil {
		return err
	}
	if dec.Outcome != approval.Approved {
		return fmt.Errorf("crontab %s not approved (%s)", plan.Action, cmp.Or(dec.Note, string(dec.Outcome)))
	}
	if auditErr != nil {
		return fmt.Errorf("approval could not be recorded in the audit log: %s", safeLine(auditErr.Error()))
	}
	applyErr := rt.client.Apply(ctx, plan)
	warnAudit(tools.AuditSystemCronOutcome(ctx, rt.auth, plan, applyErr))
	if applyErr != nil {
		return applyErr
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s %s (digest %s)\n", plan.Action, safeLine(subject), plan.NewDigest[:12])
	return err
}

func encodeIndentedJSON(cmd *cobra.Command, v any) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
