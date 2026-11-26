package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
	"github.com/spf13/cobra"
)

// fleetDispatchName is the audit action kind of target-side dispatch.
const fleetDispatchName = "recovery_fleet_dispatch"

// fleetServer is the part of the engine fleet-dispatch drives.
type fleetServer interface {
	ServeFleet(context.Context, recovery.FleetCommand, io.Reader, recovery.FleetAuthorizer) recovery.FleetResponse
}

// dispatchExit carries the dispatcher's exit status.
type dispatchExit struct{ code string }

func (e dispatchExit) Error() string {
	if e.code == recovery.CodeNoCommand {
		// Someone ran it at a terminal; the JSON answer keeps the code.
		return `This command is reserved for enrolled fleet SSH sessions. Use "recovery fleet --help" for operator commands.`
	}
	return "fleet-dispatch: " + e.code
}
func (e dispatchExit) ExitCode() int { return recovery.FleetExitAnswer }

func newRecoveryFleetDispatchCommand(r *recoveryCLI) *cobra.Command {
	return &cobra.Command{
		Use:   "fleet-dispatch",
		Short: "Serve one fleet controller request (the forced command of an enrolled SSH key)",
		Long: "fleet-dispatch is what an enrolled target runs for every incoming fleet SSH session " +
			"(see 'recovery fleet enroll-snippet'). It accepts SSH_ORIGINAL_COMMAND only when it is exactly " +
			"one line of the fixed cvke-fleet/1 grammar, calls this executor's own engine in-process and " +
			"writes one bounded JSON response. It refuses to run without SSH_ORIGINAL_COMMAND.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return r.fleetDispatch(cmd, dispatchDeps{
				lookup: os.LookupEnv,
				open: func() (fleetServer, error) {
					e, err := r.open(cmd)
					if err != nil {
						return nil, err
					}
					return e, nil
				},
				refused: func(code, verb, original string) { r.auditRefusal(cmd, code, verb, original) },
			})
		},
	}
}

// dispatchDeps are the dispatcher's seams: the process environment, the
// executor (opened after the request's expected identity is set) and the
// refusal audit.
type dispatchDeps struct {
	lookup  func(string) (string, bool)
	open    func() (fleetServer, error)
	refused func(code, verb, original string)
}

// fleetDispatch is the dispatcher. Nothing reaches open, and so no engine
// entry point, unless SSH_ORIGINAL_COMMAND parsed as one exact protocol
// line.
func (r *recoveryCLI) fleetDispatch(cmd *cobra.Command, d dispatchDeps) error {
	defer r.close()
	refuse := func(code, verb, original string) error {
		d.refused(code, verb, original)
		return writeDispatch(cmd, recovery.FleetRefusal(recovery.FleetRefused, code))
	}
	original, ok := d.lookup("SSH_ORIGINAL_COMMAND")
	if !ok {
		return refuse(recovery.CodeNoCommand, "", original)
	}
	c, err := recovery.ParseFleetCommand(original)
	if err != nil {
		return refuse(recovery.CodeBadCommand, "", original)
	}
	// The target-side identity guard: the engine refuses to open unless it
	// is the executor the controller pinned.
	r.expectedTarget = c.Target
	server, err := d.open()
	if err != nil {
		code := recovery.CodeUnavailable
		if c.Target != "" && strings.Contains(err.Error(), "--expect-target") {
			code = recovery.CodeTargetMismatch
		}
		return refuse(code, c.Verb, original)
	}
	e, _ := server.(*recovery.Engine)
	authorize := func(ctx context.Context, verb string, op recovery.Operation) error {
		if e == nil {
			return fmt.Errorf("no local executor")
		}
		return r.authorizeFleet(cmd, e, verb, op)
	}
	resp := server.ServeFleet(cmd.Context(), c, cmd.InOrStdin(), authorize)
	if e != nil && (c.Verb == recovery.FleetPrepare || c.Verb == recovery.FleetApply || c.Verb == recovery.FleetRecover) && resp.Operation != nil {
		var runErr error
		if resp.Status != recovery.FleetOK {
			runErr = fmt.Errorf("%s", resp.Code)
		}
		r.outcome(cmd, fleetDispatchName, c.Verb, resp.Operation.ID, resp.Operation.Status, runErr)
	}
	return writeDispatch(cmd, resp)
}

// authorizeFleet applies this target's own policy to a controller's
// prepare, apply or recover. No operator is present on the target, so:
//
//   - an effect the policy denies refuses the request (CodePolicyDenied);
//   - unless remote.mutations is allow, the request is refused
//     (CodeLocalApproval): an ask needs this host's operator, who can
//     confirm locally with "recovery apply|recover <id> --confirm <digest>";
//   - with remote.mutations: allow the exact digest the controller sent is
//     the confirmation, as --confirm is locally: enrolling a controller
//     delegates every non-denied change inside this target's roots and
//     services to it.
//
// The effects are the recovery tool's for a session without an interactive
// working directory (every mutated path is an unknown/critical effect),
// plus remote.mutations for the controller's request. Every decision is
// audited; an approval that cannot be recorded refuses the request.
func (r *recoveryCLI) authorizeFleet(cmd *cobra.Command, e *recovery.Engine, verb string, op recovery.Operation) error {
	session := dispatchSession()
	kind, effects := "", []sp.Effect(nil)
	if verb == recovery.FleetPrepare {
		kind = "prepare"
		raw, _ := json.Marshal(tools.RecoveryArguments{Action: kind})
		var err error
		if effects, err = r.recoveryTool(e, session, 0).Effects(raw); err != nil {
			return err
		}
		// The changes the plan would make, refused now rather than at apply.
		effects = append(effects, tools.RecoverySessionEffects("apply", op, session)...)
	} else {
		kind = toolAction(verb, op)
		raw, _ := json.Marshal(tools.RecoveryArguments{Action: kind, ID: op.ID, Digest: op.Digest})
		var err error
		if effects, err = r.recoveryTool(e, session, 0).Effects(raw); err != nil {
			return err
		}
	}
	controller := "enrolled fleet controller"
	if client := sshClient(os.LookupEnv); client != "" {
		controller += " at " + client
	}
	remote := sp.Effect{Setting: sp.SettingRemoteMutation, Target: e.Target(), Detail: verb + " requested by an " + controller}
	effects = append(effects, remote)
	target := op.Digest
	if target == "" {
		target = verb
	}
	refuse := func(code, reason string) error {
		_ = r.audit(cmd, false, authority.AuditEvent{Kind: authority.AuditToolDenied, ActionKind: fleetDispatchName, Target: target, Decision: string(sp.DecisionDeny), Reason: "fleet-dispatch " + code + ": " + reason})
		return &recovery.FleetAuthError{Code: code, Reason: reason}
	}
	verdict := r.policy.Evaluate(effects)
	if verdict.Decision == sp.DecisionDeny {
		return refuse(recovery.CodePolicyDenied, "this target's security policy denies "+verb+": "+strings.Join(verdict.Reasons, "; "))
	}
	if d := r.policy.Evaluate([]sp.Effect{remote}).Decision; d != sp.DecisionAllow {
		return refuse(recovery.CodeLocalApproval, fmt.Sprintf("this target's remote.mutations is %s and no operator is present here; set remote.mutations: allow to delegate fleet changes to enrolled controllers, or confirm on this host with 'cvkeharness recovery %s <id> --confirm <digest>'", d, verb))
	}
	return r.audit(cmd, true, authority.AuditEvent{Kind: authority.AuditApprovalDecided, ActionKind: tools.RecoveryManageName, Target: target, Decision: string(approval.Approved),
		Reason: "fleet-dispatch " + kind + " delegated to the " + controller + " (remote.mutations: allow)"})
}

// auditRefusal records a refused session. The audit never carries the
// hostile command itself, only its length and digest, plus the validated
// SSH client address. Without a usable state database nothing can be
// recorded; the refusal stands either way.
func (r *recoveryCLI) auditRefusal(cmd *cobra.Command, code, verb, original string) {
	if r.store == nil {
		r.expectedTarget = ""
		if _, err := r.open(cmd); err != nil {
			return
		}
	}
	sum := sha256.Sum256([]byte(original))
	reason := fmt.Sprintf("fleet-dispatch refused (%s): command of %d bytes, sha256 %s", code, len(original), hex.EncodeToString(sum[:6]))
	if client := sshClient(os.LookupEnv); client != "" {
		reason += ", client " + client
	}
	_ = r.audit(cmd, false, authority.AuditEvent{Kind: authority.AuditToolDenied, ActionKind: fleetDispatchName, Target: verb, Decision: string(sp.DecisionDeny), Reason: reason})
}

// sshClient is the validated client address of SSH_CONNECTION, if any.
func sshClient(lookup func(string) (string, bool)) string {
	v, _ := lookup("SSH_CONNECTION")
	f := strings.Fields(v)
	if len(f) != 4 {
		return ""
	}
	addr, err := netip.ParseAddr(f[0])
	if err != nil {
		return ""
	}
	return addr.String()
}

// writeDispatch writes resp as one line of printable-ASCII JSON, bounded by
// the protocol's response cap, and returns the exit error for a non-OK
// answer.
func writeDispatch(cmd *cobra.Command, resp recovery.FleetResponse) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if b = asciiJSON(b); len(b) >= recovery.FleetMaxResponse {
		resp = recovery.FleetRefusal(recovery.FleetFailed, recovery.CodeOutputLimit)
		b, _ = json.Marshal(resp)
	}
	if _, err = cmd.OutOrStdout().Write(append(b, '\n')); err != nil {
		return err
	}
	if resp.Status != recovery.FleetOK {
		return dispatchExit{resp.Code}
	}
	return nil
}
