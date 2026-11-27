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

// recoveryCLI is the shared state of one recovery invocation. Recovery
// deliberately initializes no provider, model or agent: it stays usable when
// login, model configuration or the conversation is broken.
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

// open loads configuration and opens the executor. An explicit --state is the
// escape hatch for a damaged or absent config.yaml: the defaults are used,
// but a configured state path is never silently changed.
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

// authority opens the audit/grant seam lazily: only mutating commands need it.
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

// manageTool and fleetTool are the recovery tools whose Effects the CLI
// evaluates and whose cards it shows, bound to the opened engine. The
// operator CLI always runs on the executor it changes, in the operator's
// working directory.
func (r *recoveryCLI) manageTool(e *recovery.Engine) tools.Tool {
	return r.recoveryTool(e, operatorSession(), 0)
}
func (r *recoveryCLI) fleetTool(e *recovery.Engine) tools.Tool {
	return r.recoveryTool(e, operatorSession(), 1)
}

func (r *recoveryCLI) recoveryTool(e *recovery.Engine, session tools.RecoverySession, i int) tools.Tool {
	list, err := tools.NewRecoveryTools(tools.RecoveryToolsConfig{Engine: e, Session: session})
	if err != nil {
		panic(err) // unreachable: e is non-nil
	}
	return list[i]
}

// operatorSession is the local operator's session: this host, the
// account's home and the current directory.
func operatorSession() tools.RecoverySession {
	s := dispatchSession()
	s.WorkDir, _ = os.Getwd()
	// Manifest paths are resolved, so compare against the resolved
	// directory: on macOS "cd /tmp/x" is /private/tmp/x.
	if real, err := filepath.EvalSymlinks(s.WorkDir); err == nil && s.WorkDir != "" {
		s.WorkDir = real
	}
	return s
}

// workDirAdvice explains a deny that only the working-directory rule
// caused: the local CLI uses the shell's current directory as its working
// directory, so a change outside it counts as an unknown command (denied
// under extra_strict) until the operator changes directory or the policy.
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

// dispatchSession is the target side of a fleet session: this host and the
// account's home, and no interactive working directory, so every mutated
// path carries the unknown/critical effect.
func dispatchSession() tools.RecoverySession {
	host, _ := os.Hostname()
	home, _ := osroot.Home()
	return tools.RecoverySession{Host: host, Home: home, Local: true}
}

// approvalNoTerminal is the CLI broker's note for a request it could not
// show because stdin is not a terminal.
const approvalNoTerminal = "input is not a terminal"

// authorization describes one mutating CLI action.
type authorization struct {
	tool tools.Tool
	args any
	card approval.EffectCard
	// digest is the exact reviewed digest the action will execute.
	digest string
	// confirm is the operator's --confirm value; empty asks interactively.
	confirm string
	// checkPolicy refuses an action the effective policy denies, and
	// auditRequired refuses it when its approval cannot be audited (as the
	// agent loop does). Both hold for forward work: apply, SSH
	// confirmation, and a recover that would finish forward work (see
	// forwardRecovery). Restoring prior state skips the policy gate beyond
	// the operator's confirmation and only warns about a failed audit write,
	// so operator recovery stays available.
	checkPolicy   bool
	auditRequired bool
}

// authorize is the CLI's human confirmation: either --confirm with the exact
// reviewed digest (non-interactive, used by scripts and fleet dispatch) or an
// Effect Card answered through the CLI approval broker on a terminal. A
// --confirm digest is human authorization, never a policy-deny bypass.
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

// audit records event. When required, a failure is returned; otherwise it is
// reported on stderr and the command continues.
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

// outcome audits the journaled status a mutation ended in.
func (r *recoveryCLI) outcome(cmd *cobra.Command, tool, action, id, status string, runErr error) {
	reason := action + " (operator recovery CLI)"
	if runErr != nil {
		reason += ": " + runErr.Error()
	}
	_ = r.audit(cmd, false, authority.AuditEvent{Kind: authority.AuditRecoveryOutcome, ActionKind: tool, Target: id, Decision: status, Reason: reason})
}

// print writes v as indented JSON, then returns err. Non-ASCII and DEL are
// emitted as \u escapes, so the output is printable ASCII (terminal safe)
// while decoding it, as the fleet controller does with a target executor's
// output, still yields the exact journaled strings.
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

// maskDiagnostics masks the free-form problem text of journaled records at
// this output boundary. The journal stores the engine's own diagnostics as
// written; manifests and digests are printed exactly, since the fleet
// controller verifies them.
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

// displayErr keeps errors.Is/As working while the printed text is masked and
// stripped of terminal controls.
type displayErr struct{ err error }

func (e displayErr) Error() string { return termui.SanitizeLine(secrets.Mask(e.err.Error())) }
func (e displayErr) Unwrap() error { return e.err }

func displayError(err error) error {
	if err == nil {
		return nil
	}
	return displayErr{err}
}

// decodeFile strictly decodes one JSON value from path, bounded to limit.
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
	// run opens the engine, runs fn and closes the store.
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
				// Operation JSON only when an operation exists.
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

// forwardRecovery reports whether action on op performs forward work and
// therefore needs apply's rules. apply always does. recover restores prior
// state, except recover_snapshot, which can finish an interrupted
// checkpoint or a namespace exchange that had not happened yet.
func forwardRecovery(ctx context.Context, e *recovery.Engine, action, kind string, op recovery.Operation) (bool, error) {
	switch {
	case action == "apply":
		return true, nil
	case kind == "recover_snapshot":
		return e.SnapshotResumeForward(ctx, op.ID, op.Digest)
	}
	return false, nil
}

// toolAction names the recovery_manage action for an operation's kind.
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
			// Refuses (ErrForwardWork) if the operation moved on since it
			// was classified; nothing forward runs under restoration rules.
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
