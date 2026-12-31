// Registers recovery commands and wires their sessions, tools, and approval handling.

package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newRecoveryCommand()) }

type recoveryCLI struct {
	statePath, expectedTarget string
	roots                     []string
	auditJSONLOnly            bool

	cfg    *config.Config
	policy sp.EffectivePolicy
	store  *state.Store
	engine *recovery.Engine
	auth   authority.Authority
}

func (r *recoveryCLI) open(cmd *cobra.Command) (*recovery.Engine, error) {
	if !recovery.Supported() {
		return nil, recovery.ErrUnsupportedPlatform
	}
	cfg, err := config.Load()
	if err != nil {
		if r.statePath == "" {
			return nil, fmt.Errorf("load configuration: %w; pass --state to recover independently", err)
		}
		cfg = config.DefaultConfig()
	}
	policy, err := cfg.EffectiveSecurity()
	if err != nil {
		return nil, fmt.Errorf("security policy: %w", err)
	}
	path := r.statePath
	if path == "" {
		dir, err := config.Dir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, "state.db")
	}
	store, err := state.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open state: %w", err)
	}
	opts := cfg.Recovery.Options(policy.Hash)
	if r.roots != nil {
		opts.Roots = append([]string(nil), r.roots...)
	}
	engine, err := recovery.New(cmd.Context(), store, opts)
	if err == nil && r.expectedTarget != "" && engine.Target() != r.expectedTarget {
		err = fmt.Errorf("executor identity does not match --expect-target")
	}
	if err != nil {
		store.Close()
		return nil, err
	}
	r.cfg, r.policy, r.store, r.engine = cfg, policy, store, engine
	return engine, nil
}

func (r *recoveryCLI) close() {
	if r.store != nil {
		_ = r.store.Close()
	}
}

func (r *recoveryCLI) authority(ctx context.Context) (authority.Authority, error) {
	if r.auth != nil {
		return r.auth, nil
	}
	auth, err := authority.New(ctx, r.store, authority.Options{Policy: r.policy, ResolveSecret: r.cfg.SecretResolver().ResolveSecret, AuditJSONLOnly: r.auditJSONLOnly})
	if err != nil {
		return nil, fmt.Errorf("authority: %w", err)
	}
	r.auth = auth
	return auth, nil
}

func (r *recoveryCLI) manageTool(e *recovery.Engine) tools.Tool {
	return r.recoveryTool(e, operatorSession(), 0)
}
func (r *recoveryCLI) fleetTool(e *recovery.Engine) tools.Tool {
	return r.recoveryTool(e, operatorSession(), 1)
}

func (r *recoveryCLI) recoveryTool(e *recovery.Engine, session tools.RecoverySession, i int) tools.Tool {
	list, err := tools.NewRecoveryTools(tools.RecoveryToolsConfig{Engine: e, Session: session})
	if err != nil {
		panic(err)
	}
	return list[i]
}

func operatorSession() tools.RecoverySession {
	s := dispatchSession()
	s.WorkDir, _ = os.Getwd()
	if real, err := filepath.EvalSymlinks(s.WorkDir); err == nil && s.WorkDir != "" {
		s.WorkDir = real
	}
	return s
}

func workDirAdvice(policy sp.EffectivePolicy, effects []sp.Effect) string {
	wd := operatorSession().WorkDir
	if wd == "" {
		return ""
	}
	var outside []string
	var rest []sp.Effect
	for _, e := range effects {
		if e.Setting == sp.SettingUnknownCommands && filepath.IsAbs(e.Target) && !shell.CriticalMutation(e.Target, operatorSession().Home) {
			if rel, err := filepath.Rel(wd, filepath.Clean(e.Target)); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				outside = append(outside, e.Target)
				continue
			}
		}
		rest = append(rest, e)
	}
	if len(outside) == 0 || (len(rest) > 0 && policy.Evaluate(rest).Decision == sp.DecisionDeny) {
		return ""
	}
	return fmt.Sprintf(". The recovery CLI treats the shell's current directory as its working directory, and %s is outside the current directory %s, so the change counts as an unknown command. cd into the directory that holds them and run the command again, or adjust the security policy (%s)",
		strings.Join(outside, ", "), wd, sp.SettingUnknownCommands)
}

func dispatchSession() tools.RecoverySession {
	host, _ := os.Hostname()
	home, _ := osroot.Home()
	return tools.RecoverySession{Host: host, Home: home, Local: true}
}

const approvalNoTerminal = "input is not a terminal"

type authorization struct {
	tool          tools.Tool
	args          any
	card          approval.EffectCard
	digest        string
	confirm       string
	checkPolicy   bool
	auditRequired bool
}

func (r *recoveryCLI) authorize(cmd *cobra.Command, a authorization) error {
	ctx := cmd.Context()
	raw, err := json.Marshal(a.args)
	if err != nil {
		return err
	}
	effects, err := a.tool.Effects(raw)
	if err != nil {
		return err
	}
	verdict := r.policy.Evaluate(effects)
	if a.checkPolicy && verdict.Decision == sp.DecisionDeny {
		reason := "policy denies " + a.tool.Name()
		for _, why := range verdict.Reasons {
			reason += "; " + why
		}
		reason += workDirAdvice(r.policy, effects)
		r.audit(cmd, false, authority.AuditEvent{Kind: authority.AuditToolDenied, ActionKind: a.tool.Name(), Target: a.digest, Decision: string(sp.DecisionDeny), Reason: reason})
		return errors.New(reason)
	}
	decision, channel := approval.Rejected, "cli"
	switch {
	case a.confirm != "":
		if a.confirm != a.digest {
			return fmt.Errorf("--confirm does not match the reviewed digest %s", a.digest)
		}
		decision, channel = approval.Approved, "cli --confirm"
	default:
		host, _ := os.Hostname()
		card := a.card
		card.Effects = effects
		card.Target.Host = host
		if r.cfg.Target != nil {
			card.Target.Environment = r.cfg.Target.Environment
		}
		card.Tier = max(card.Tier, approval.Tier1)
		card.Summary += " · digest " + a.digest
		if card.SalientTarget == "" {
			card.SalientTarget = approval.SalientTarget(card)
		}
		card.Tier = approval.EffectiveTier(card)
		id := make([]byte, 8)
		_, _ = rand.Read(id)
		reason := "operator recovery action"
		if len(verdict.Reasons) > 0 {
			reason = verdict.Reasons[0]
		}
		req := approval.Request{ID: hex.EncodeToString(id), Card: card, Reason: reason, ExpiresAt: time.Now().Add(5 * time.Minute)}
		dec, err := approval.NewCLIBroker(cmd.InOrStdin(), cmd.ErrOrStderr()).Decide(ctx, req)
		if err != nil {
			return err
		}
		decision = dec.Outcome
		if decision != approval.Approved {
			note := ""
			if dec.Note != "" {
				note = " (" + dec.Note + ")"
			}
			r.audit(cmd, false, authority.AuditEvent{Kind: authority.AuditApprovalDecided, ActionKind: a.tool.Name(), Target: a.digest, Decision: string(decision), Reason: "operator recovery CLI" + note})
			if dec.Note == approvalNoTerminal {
				return errors.New("Approval requires a terminal. For scripted use, inspect the operation and pass its reviewed digest with --confirm.")
			}
			return fmt.Errorf("not approved%s; pass --confirm %s to authorize non-interactively", note, a.digest)
		}
	}
	return r.audit(cmd, a.auditRequired, authority.AuditEvent{Kind: authority.AuditApprovalDecided, ActionKind: a.tool.Name(), Target: a.digest, Decision: string(decision), Reason: "operator recovery CLI (" + channel + ")"})
}

func (r *recoveryCLI) audit(cmd *cobra.Command, required bool, event authority.AuditEvent) error {
	event.Time = time.Now()
	auth, err := r.authority(cmd.Context())
	if err == nil {
		err = auth.Audit(context.WithoutCancel(cmd.Context()), event)
	}
	if err == nil {
		return nil
	}
	if required {
		return fmt.Errorf("not run: the approval could not be recorded in the audit log: %w", err)
	}
	fmt.Fprintln(cmd.ErrOrStderr(), "warning: audit event not recorded:", termui.SanitizeLine(secrets.Mask(err.Error())))
	return nil
}

func (r *recoveryCLI) outcome(cmd *cobra.Command, tool, action, id, status string, runErr error) {
	reason := action + " (operator recovery CLI)"
	if runErr != nil {
		reason += ": " + runErr.Error()
	}
	_ = r.audit(cmd, false, authority.AuditEvent{Kind: authority.AuditRecoveryOutcome, ActionKind: tool, Target: id, Decision: status, Reason: reason})
}

func printRecovery(cmd *cobra.Command, v any, err error) error {
	v = maskDiagnostics(v)
	if v != nil {
		b, mErr := json.MarshalIndent(v, "", "  ")
		if mErr != nil {
			return errors.Join(err, mErr)
		}
		b = append(asciiJSON(b), '\n')
		if _, wErr := cmd.OutOrStdout().Write(b); wErr != nil {
			return errors.Join(err, wErr)
		}
	}
	return displayError(err)
}

func maskDiagnostics(v any) any {
	switch r := v.(type) {
	case recovery.Operation:
		r.Problem = secrets.Mask(r.Problem)
		return r
	case recovery.FleetBatch:
		r.Problem = secrets.Mask(r.Problem)
		return r
	case []recovery.OperationRecord:
		out := slices.Clone(r)
		for i := range out {
			out[i].Problem = secrets.Mask(out[i].Problem)
		}
		return out
	case []recovery.BatchRecord:
		out := slices.Clone(r)
		for i := range out {
			out[i].Problem = secrets.Mask(out[i].Problem)
		}
		return out
	}
	return v
}

func asciiJSON(b []byte) []byte {
	var out bytes.Buffer
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		switch {
		case r < 0x7f && size == 1:
			out.WriteByte(b[0])
		case r > 0xffff:
			r1, r2 := utf16Pair(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, r1, r2)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
		b = b[size:]
	}
	return out.Bytes()
}

func utf16Pair(r rune) (rune, rune) {
	r -= 0x10000
	return 0xd800 + (r>>10)&0x3ff, 0xdc00 + r&0x3ff
}

type displayErr struct{ err error }

func (e displayErr) Error() string { return termui.SanitizeLine(secrets.Mask(e.err.Error())) }
func (e displayErr) Unwrap() error { return e.err }

func displayError(err error) error {
	if err == nil {
		return nil
	}
	return displayErr{err}
}

func decodeFile(path string, limit int64, v any) error {
	if path == "" {
		return fmt.Errorf("--request is required")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > limit {
		return fmt.Errorf("request exceeds %d bytes", limit)
	}
	return recovery.DecodeStrict(b, v)
}

func newRecoveryCommand() *cobra.Command {
	return newRecoveryCLICommand(&recoveryCLI{})
}

func newRecoveryCLICommand(r *recoveryCLI) *cobra.Command {
	root := &cobra.Command{Use: "recovery", Short: "Prepare, inspect and restore recoverable system changes without a model", Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().StringVar(&r.statePath, "state", "", "State database path (defaults to ~/.cvkeharness/state.db)")
	root.PersistentFlags().StringVar(&r.expectedTarget, "expect-target", "", "Refuse actions unless this executor identity matches")
	root.PersistentFlags().StringSliceVar(&r.roots, "root", nil, "Operator-authorized file root; repeat for multiple roots (replaces recovery.roots)")
	run := func(fn func(*cobra.Command, []string, *recovery.Engine) error) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, args []string) error {
			e, err := r.open(cmd)
			if err != nil {
				return displayError(err)
			}
			defer r.close()
			return fn(cmd, args, e)
		}
	}
	root.AddCommand(newRecoveryCalculateCommand())
	root.AddCommand(newRecoverySSHCommand(r, run))
	root.AddCommand(newRecoveryFleetCommand(r, run))
	root.AddCommand(newRecoveryFleetDispatchCommand(r))
	root.AddCommand(&cobra.Command{Use: "identity", Short: "Show this machine/principal executor identity for operator enrollment", Args: cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
			return printRecovery(cmd, map[string]string{"target": e.Target()}, nil)
		})})
	var requestPath string
	prepare := &cobra.Command{Use: "prepare", Short: "Capture private backups and an exact immutable file manifest", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var req recovery.Request
			if err := decodeFile(requestPath, 12<<20, &req); err != nil {
				return displayError(err)
			}
			return run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
				op, err := e.Prepare(cmd.Context(), req)
				if errors.Is(err, recovery.ErrProtectedPath) {
					err = fmt.Errorf("Preparation refused. This path is protected: %w", err)
				}
				var v any
				if op.ID != "" {
					v = op
				}
				return printRecovery(cmd, v, err)
			})(cmd, args)
		}}
	prepare.Flags().StringVar(&requestPath, "request", "", "JSON request file containing an exact changes array")
	root.AddCommand(prepare)

	snapshots := &cobra.Command{Use: "snapshot", Short: "Plan native Btrfs checkpoints and whole-subvolume restoration", Args: cobra.NoArgs}
	snapshots.AddCommand(&cobra.Command{Use: "targets", Short: "List operator-defined snapshot targets", Args: cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
			return printRecovery(cmd, e.SnapshotTargets(), nil)
		})})
	snapshots.AddCommand(&cobra.Command{Use: "prepare <target-name>", Short: "Prepare a reviewed native checkpoint plan", Args: cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, args []string, e *recovery.Engine) error {
			op, err := e.PrepareSnapshot(cmd.Context(), args[0])
			return printRecovery(cmd, op, err)
		})})
	var checkpointDigest string
	restorePlan := &cobra.Command{Use: "restore-prepare <checkpoint-id>", Short: "Review current tree before restoring a committed checkpoint", Args: cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, args []string, e *recovery.Engine) error {
			op, err := e.PrepareSnapshotRestore(cmd.Context(), args[0], checkpointDigest)
			return printRecovery(cmd, op, err)
		})}
	restorePlan.Flags().StringVar(&checkpointDigest, "checkpoint-digest", "", "Exact digest of the committed checkpoint")
	snapshots.AddCommand(restorePlan)
	root.AddCommand(snapshots)

	root.AddCommand(&cobra.Command{Use: "services", Short: "List operator-configured recovery service instances", Args: cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
			return printRecovery(cmd, e.Services(), nil)
		})})
	root.AddCommand(&cobra.Command{Use: "list", Short: "List recorded recovery operations", Args: cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, _ []string, e *recovery.Engine) error {
			ops, err := e.List(cmd.Context())
			return printRecovery(cmd, ops, err)
		})})
	root.AddCommand(&cobra.Command{Use: "inspect <operation-id>", Short: "Show the immutable operation manifest and recorded status", Args: cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, args []string, e *recovery.Engine) error {
			op, err := e.Inspect(cmd.Context(), args[0])
			return printRecovery(cmd, op, err)
		})})
	root.AddCommand(&cobra.Command{Use: "reconcile <operation-id>", Short: "Mark interrupted execution for explicit recovery; does not mutate target files", Args: cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, args []string, e *recovery.Engine) error {
			op, err := e.Reconcile(cmd.Context(), args[0])
			return printRecovery(cmd, op, err)
		})})
	for _, action := range []string{"apply", "recover"} {
		var confirm string
		short := map[string]string{
			"apply":   "Apply a reviewed manifest (approve its card, or pass --confirm <digest>)",
			"recover": "Restore this operation's unchanged outputs (approve its card, or pass --confirm <digest>)",
		}[action]
		c := &cobra.Command{Use: action + " <operation-id>", Short: short, Args: cobra.ExactArgs(1),
			RunE: run(func(cmd *cobra.Command, args []string, e *recovery.Engine) error {
				return r.applyOrRecover(cmd, e, action, args[0], confirm)
			})}
		c.Flags().StringVar(&confirm, "confirm", "", "Exact reviewed manifest digest; explicitly authorizes this operation")
		root.AddCommand(c)
	}
	return root
}

func forwardRecovery(ctx context.Context, e *recovery.Engine, action, kind string, op recovery.Operation) (bool, error) {
	switch {
	case action == "apply":
		return true, nil
	case kind == "recover_snapshot":
		return e.SnapshotResumeForward(ctx, op.ID, op.Digest)
	}
	return false, nil
}

func toolAction(base string, op recovery.Operation) string {
	switch {
	case op.Plan.SSH != nil:
		return base + "_ssh"
	case op.Plan.Snapshot != nil:
		return base + "_snapshot"
	case op.Plan.Service != nil:
		return base + "_service"
	}
	return base
}

func (r *recoveryCLI) applyOrRecover(cmd *cobra.Command, e *recovery.Engine, action, id, confirm string) error {
	ctx := cmd.Context()
	op, err := e.Inspect(ctx, id)
	if err != nil {
		return printRecovery(cmd, nil, err)
	}
	kind := toolAction(action, op)
	forward, err := forwardRecovery(ctx, e, action, kind, op)
	if err != nil {
		return printRecovery(cmd, nil, err)
	}
	err = r.authorize(cmd, authorization{
		tool: r.manageTool(e), args: tools.RecoveryArguments{Action: kind, ID: id, Digest: op.Digest},
		card: tools.RecoveryCard(kind, op), digest: op.Digest, confirm: confirm,
		checkPolicy: forward, auditRequired: forward,
	})
	if err != nil {
		return displayError(err)
	}
	digest := op.Digest
	switch kind {
	case "apply_ssh":
		op, err = e.ApplySSH(ctx, id, digest)
	case "apply_snapshot":
		op, err = e.ApplySnapshot(ctx, id, digest)
	case "apply_service":
		op, err = e.ApplyService(ctx, id, digest)
	case "apply":
		op, err = e.Apply(ctx, id, digest)
	case "recover_ssh":
		op, err = e.RecoverSSH(ctx, id, digest)
	case "recover_snapshot":
		if forward {
			op, err = e.ResumeSnapshot(ctx, id, digest)
		} else {
			op, err = e.RecoverSnapshot(ctx, id, digest)
		}
	case "recover_service":
		op, err = e.RecoverService(ctx, id, digest)
	default:
		op, err = e.Recover(ctx, id, digest)
	}
	r.outcome(cmd, tools.RecoveryManageName, kind, op.ID, op.Status, err)
	return printRecovery(cmd, op, err)
}
