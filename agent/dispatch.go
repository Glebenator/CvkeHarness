package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"runtime/debug"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/cases"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	"github.com/glebenator/cvkeharness/provider"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

// GenericAnalyzerVersion is GrantScope.AnalyzerVersion for tools without
// their own grant contract: their effects come from Tool.Effects, and a
// change to how the loop binds them must invalidate outstanding grants.
const GenericAnalyzerVersion = "agent-generic/2"

const (
	maxArgsBytes     = 256 << 10
	maxArgsDepth     = 64
	maxDetailToModel = 2048
	// reviewedPlanMargin is how long past the grant TTL a reviewed plan
	// stays valid for the tool's re-verification before its first change.
	reviewedPlanMargin = time.Minute
)

// ErrToolCrashed ends a turn whose tool panicked: what it did on the host
// is unknown, so the loop neither continues nor retries.
var ErrToolCrashed = errors.New("agent: a tool crashed; its outcome is unknown")

// shellContract is the shell tool's own review-and-grant contract (see
// tools.ShellTool): the loop reviews and mints, Run consumes.
type shellContract interface {
	Preflight(args json.RawMessage) (tools.ShellReview, error)
}

// dispatch authorizes and runs one tool call and returns the tool message
// content for the model, plus a non-nil error when the turn must end (a
// tool crashed). This file is the only code in the process that calls
// Tool.Run (enforced by TestOnlyDispatcherRunsTools), and only through
// execute, after one of these paths:
//
//   - Precheck (when implemented) refused nothing, Effects succeeded, the
//     policy verdict (made stricter by the TaintLock) is allow, the call
//     is a verified read (read-class effects, and a read-only tool or call
//     or a dry-run card), and a tools.Reviewer reviewed the call (its card
//     is not shown); or
//   - the verdict is ask (or an allow raised to ask because the call is
//     not a verified read, see verifiedRead), the broker approved at the
//     card's tier, the
//     action was re-derived unchanged, and the Authority minted a
//     single-use grant for exactly that scope, which is consumed before the
//     run (generic tools here, the shell tool inside its Run, which the
//     loop marks with tools.WithGrantRequired). A minted grant the run did
//     not consume is revoked; or
//   - under approval.allowed_changes: run, the verdict is allow for a
//     change no floor in allowed_change.go holds back: it is audited as
//     tool.ran_unapproved and runs with no card or grant (the shell tool
//     only for the reviewed digest, see tools.WithAllowedChange).
//
// Every call emits exactly one EventToolStarted followed by exactly one
// EventToolFinished.
func (a *Agent) dispatch(ctx context.Context, call provider.ToolCall) (string, error) {
	ev := &ToolEvent{CallID: oneLine(call.ID, 128), Name: oneLine(call.Name, 64)}
	tool, ok := a.opts.Registry.Get(call.Name)
	if !ok {
		a.emitTool(EventToolStarted, ev)
		a.audit(ctx, authority.AuditToolDenied, call.Name, "", "refused", "unknown tool")
		return a.finish(ev, ToolError, fmt.Sprintf("unknown tool %q; available tools: %s", ev.Name, strings.Join(a.opts.Registry.Names(), ", "))), nil
	}
	args, err := normalizeArgs(call.Arguments)
	if err != nil {
		a.emitTool(EventToolStarted, ev)
		return a.finish(ev, ToolError, "invalid arguments: "+err.Error()), nil
	}
	display := describeArgs(args)
	ev.Summary = oneLine(display, 200)
	if journal, ok := a.opts.Broker.(approvedActionJournal); ok {
		key, err := a.nextApprovedActionKey(ctx, tool.Name(), args)
		if err == nil {
			var content string
			var replayed bool
			content, replayed, err = a.replayApprovedAction(ctx, journal, key, ev)
			if replayed {
				return content, nil
			}
		}
		if err != nil {
			a.emitTool(EventToolStarted, ev)
			return a.finish(ev, ToolError, "could not verify the approved action result"), err
		}
	}
	if sh, ok := tool.(shellContract); ok {
		return a.dispatchShell(ctx, tool, sh, args, display, ev)
	}
	return a.dispatchGeneric(ctx, tool, args, display, ev)
}

func (a *Agent) dispatchGeneric(ctx context.Context, tool tools.Tool, args json.RawMessage, display string, ev *ToolEvent) (string, error) {
	if pc, ok := tool.(tools.Prechecker); ok {
		if err := pc.Precheck(args); err != nil {
			a.emitTool(EventToolStarted, ev)
			return a.refuse(ctx, ev, display, err), nil
		}
	}
	effects, err := tool.Effects(args)
	if err != nil {
		a.emitTool(EventToolStarted, ev)
		return a.refuse(ctx, ev, display, err), nil
	}
	decision, reason, stop := a.decide(ctx, tool.Name(), args, effects)
	switch decision {
	case sp.DecisionAllow, sp.DecisionAsk:
	default:
		ev.Decision = string(decision)
		a.emitTool(EventToolStarted, ev)
		a.audit(ctx, authority.AuditToolDenied, tool.Name(), display, string(decision), reason)
		return a.finish(ev, ToolDenied, reason), stop
	}

	// A Reviewer may bind its Run to what Review computed (package_manage
	// binds its plan), so review on allow and ask; on a verified read the
	// card is simply not shown.
	var reviewed *approval.EffectCard
	if r, ok := tool.(tools.Reviewer); ok {
		card, err := r.Review(ctx, args)
		if err != nil {
			a.emitTool(EventToolStarted, ev)
			return a.refuse(ctx, ev, display, err), nil
		}
		reviewed = &card
	}
	card := a.genericCard(tool, display, reviewed, effects)
	// Tier 0 is for verified reads only: a policy allow runs any other call
	// (a change, an unconfined step, network traffic) only once approved,
	// at the tier its card computes, and an unattended run queues it.
	var unapproved error
	if decision == sp.DecisionAllow && !verifiedRead(tool, args, effects, card) {
		if ok, floor := a.allowedChange(tool.Name(), effects, card); ok {
			unapproved = a.auditAllowedChange(ctx, ev, tool.Name(), display)
		} else if floor != "" {
			decision, reason = sp.DecisionAsk, floor
		} else {
			decision, reason = sp.DecisionAsk, "the policy allows "+tool.Name()+", but only confined reads and dry runs run without approval"
		}
	}
	ev.Decision = string(decision)
	a.emitTool(EventToolStarted, ev)
	if unapproved != nil {
		return a.finish(ev, ToolError, unapproved.Error()), nil
	}
	// The reviewed plan is bound only once the call is authorized, on the
	// loop's clock, for as long as a grant lives (plus a margin for the
	// tool's own re-check): a decision taken late in the approval window
	// must not leave the tool a plan that expires between side effects.
	runCtx := func() context.Context {
		if card.PlanDigest == "" {
			return ctx
		}
		return tools.WithReviewedPlan(ctx, args, card.PlanDigest, a.opts.Now, a.opts.GrantTTL+reviewedPlanMargin)
	}
	if decision == sp.DecisionAllow {
		return a.runTool(runCtx(), tool, args, ev)
	}

	scope := a.genericScope(tool.Name(), args, effects)
	if card.PlanDigest != "" {
		scope.EffectDigest = plannedEffectDigest(scope.EffectDigest, card.PlanDigest)
	}
	digest, status, detail, resumedID := a.approve(ctx, ev, display, card, scope, reason)
	if status != ToolOK {
		return a.finish(ev, status, detail), a.stopForApproval(ev, status)
	}
	// Derive the action again before anything is minted: if what the
	// effects describe changed while the operator decided, the approval
	// does not cover it.
	fresh, err := tool.Effects(args)
	if err != nil {
		a.revoke(ctx, resumedID)
		return a.refuse(ctx, ev, display, err), nil
	}
	if effectDigest(fresh) != effectDigest(effects) {
		a.revoke(ctx, resumedID)
		return a.finish(ev, ToolError, "not run: what the action would do changed after it was reviewed; it needs a fresh approval"), nil
	}
	if d, why, stop := a.decide(ctx, tool.Name(), args, fresh); d != sp.DecisionAllow && d != sp.DecisionAsk {
		a.revoke(ctx, resumedID)
		a.audit(ctx, authority.AuditToolDenied, tool.Name(), display, string(d), why)
		return a.finish(ev, ToolDenied, why), stop
	}
	grant, err := a.approvedGrant(ctx, scope, digest, resumedID)
	if err != nil {
		return a.finish(ev, ToolError, err.Error()), nil
	}
	consumed, err := a.opts.Authority.ConsumeGrant(ctx, scope)
	if err != nil || !consumed {
		a.revoke(ctx, grant.ID)
		return a.finish(ev, ToolError, "not run: the approval grant could not be consumed (the policy or the action changed after the review)"), nil
	}
	// The marker tells tools that gate their own unconfined steps on an
	// approval (log_inspect, service_inspect) that this call was approved.
	return a.runApprovedAction(tools.WithGrantRequired(runCtx()), tool, args, ev, grant.ID)
}

// dispatchShell follows tools.ShellTool's contract: Preflight, then either
// Run directly (a confined read the policy allows) or card, broker, a fresh
// Preflight compared with the reviewed one, MintGrant and Run marked with
// tools.WithGrantRequired, which consumes the grant itself whatever its
// own preflight says. shell.ErrApprovalRequired means the reviewed state
// drifted: review again, at most once automatically.
func (a *Agent) dispatchShell(ctx context.Context, tool tools.Tool, sh shellContract, args json.RawMessage, display string, ev *ToolEvent) (string, error) {
	started := false
	start := func() {
		if !started {
			started = true
			a.emitTool(EventToolStarted, ev)
		}
	}
	drifted := func(attempt int) bool {
		if attempt > 0 {
			return false
		}
		a.emit(Event{Kind: EventNotice, Text: "the command's reviewed state changed before it ran; asking again"})
		return true
	}
	for attempt := 0; ; attempt++ {
		review, err := sh.Preflight(args)
		if review.Card.Confined {
			ev.Confinement = "confined"
		} else {
			ev.Confinement = "unconfined"
		}
		if err != nil {
			start()
			return a.refuse(ctx, ev, display, err), nil
		}
		decision, reason, stop := a.decide(ctx, tool.Name(), args, review.Assessment.Effects)
		runCtx := ctx
		ev.Unapproved = ""
		var unapproved error
		if review.NeedsApproval && decision == sp.DecisionAllow {
			card := review.Card
			card.Operation = nil
			if ok, floor := a.allowedChange(tool.Name(), review.Assessment.Effects, a.finalizeCard(card)); ok {
				unapproved = a.auditAllowedChange(ctx, ev, tool.Name(), display)
				runCtx = tools.WithAllowedChange(ctx, review.ExecutionDigest)
			} else if floor != "" {
				decision, reason = sp.DecisionAsk, floor
			} else {
				decision, reason = sp.DecisionAsk, "the command needs approval to run ("+review.Card.Summary+")"
			}
		}
		ev.Decision = string(decision)
		start()
		if unapproved != nil {
			return a.finish(ev, ToolError, unapproved.Error()), nil
		}
		switch decision {
		case sp.DecisionAllow:
			res, err := a.execute(runCtx, tool, args)
			if errors.Is(err, shell.ErrApprovalRequired) && drifted(attempt) {
				continue
			}
			return a.finishRun(ctx, ev, tool.Name(), res, err)
		case sp.DecisionAsk:
		default:
			a.audit(ctx, authority.AuditToolDenied, tool.Name(), display, string(decision), reason)
			return a.finish(ev, ToolDenied, reason), stop
		}
		reason += a.taintLockWarning(review.Taint)
		review.Card.Operation = nil
		digest, status, detail, resumedID := a.approve(ctx, ev, display, a.finalizeCard(review.Card), review.Scope, reason)
		if status != ToolOK {
			return a.finish(ev, status, detail), a.stopForApproval(ev, status)
		}
		fresh, err := sh.Preflight(args)
		if err != nil {
			a.revoke(ctx, resumedID)
			return a.refuse(ctx, ev, display, err), nil
		}
		if !reflect.DeepEqual(fresh.Scope, review.Scope) {
			a.revoke(ctx, resumedID)
			if drifted(attempt) {
				continue
			}
			return a.finish(ev, ToolError, "not run: the command's reviewed state changed again after it was approved; it needs a fresh approval"), nil
		}
		grant, err := a.approvedGrant(ctx, review.Scope, digest, resumedID)
		if err != nil {
			return a.finish(ev, ToolError, err.Error()), nil
		}
		if _, queued := a.opts.Broker.(approvedActionJournal); queued {
			content, stop := a.runApprovedAction(tools.WithGrantRequired(ctx), tool, args, ev, grant.ID)
			a.revoke(ctx, grant.ID)
			return content, stop
		}
		res, err := a.execute(tools.WithGrantRequired(ctx), tool, args)
		// A no-op when Run consumed it; otherwise the grant must not
		// outlive the run it was minted for.
		a.revoke(ctx, grant.ID)
		if errors.Is(err, shell.ErrApprovalRequired) && drifted(attempt) {
			continue
		}
		return a.finishRun(ctx, ev, tool.Name(), res, err)
	}
}

// approvedGrant mints a live approval or checks that the scope still
// matches the queued approval selected by ResumeApproval. For replay,
// ConsumeGrant selects that receipt's grant and checks its scope again.
func (a *Agent) approvedGrant(ctx context.Context, scope authority.GrantScope, digest, resumedID string) (authority.Grant, error) {
	grant := authority.Grant{ID: resumedID}
	var current string
	if resumedID != "" {
		var err error
		current, err = a.opts.Authority.ScopeDigest(ctx, scope)
		if err != nil {
			a.revoke(ctx, resumedID)
			return authority.Grant{}, fmt.Errorf("could not verify the queued approval grant: %w", err)
		}
	} else {
		var err error
		grant, err = a.opts.Authority.MintGrant(ctx, scope, a.opts.GrantTTL)
		if err != nil {
			return grant, fmt.Errorf("could not record the approval grant: %w", err)
		}
		current = grant.Digest
	}
	if current != digest {
		a.revoke(ctx, grant.ID)
		return authority.Grant{}, errors.New("not run: the policy changed after approval")
	}
	return grant, nil
}

func (a *Agent) revoke(ctx context.Context, grantID string) {
	if grantID == "" {
		return
	}
	if err := a.opts.Authority.RevokeGrant(context.WithoutCancel(ctx), grantID); err != nil {
		a.emit(Event{Kind: EventNotice, Text: oneLine("an unused approval grant could not be revoked: "+err.Error(), 300)})
	}
}

// emitTool sends a copy of ev, so observers may keep it.
func (a *Agent) emitTool(kind EventKind, ev *ToolEvent) {
	c := *ev
	a.emit(Event{Kind: kind, Tool: &c})
}

// panicError is what execute returns when Tool.Run panicked.
type panicError struct {
	value any
	stack []byte
}

func (e *panicError) Error() string { return "the tool crashed; its outcome is unknown" }

// execute is the single call site of Tool.Run. A panic inside the tool is
// recovered and reported as a *panicError.
func (a *Agent) execute(ctx context.Context, tool tools.Tool, args json.RawMessage) (res tools.Result, err error) {
	ctx, cancel := context.WithTimeout(ctx, a.opts.ToolTimeout)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			res, err = tools.Result{}, &panicError{value: p, stack: debug.Stack()}
		}
	}()
	return tool.Run(ctx, args)
}

func (a *Agent) runTool(ctx context.Context, tool tools.Tool, args json.RawMessage, ev *ToolEvent) (string, error) {
	res, err := a.execute(ctx, tool, args)
	return a.finishRun(ctx, ev, tool.Name(), res, err)
}

// decide evaluates effects under the current policy, then lets the
// TaintLock make the decision stricter (never laxer). A denial by the lock
// during unattended probe diagnosis ends the turn before another model call.
func (a *Agent) decide(ctx context.Context, name string, args json.RawMessage, effects []sp.Effect) (sp.Decision, string, error) {
	verdict := a.opts.Authority.Policy().Evaluate(effects)
	decision, reason := verdict.Decision, strings.Join(verdict.Reasons, "; ")
	if a.opts.TaintLock != nil {
		call := TaintCall{
			Tool: name, Args: bytes.Clone(args), Effects: append([]sp.Effect(nil), effects...),
			Taint: a.taint.snapshot(), Unattended: a.opts.Unattended,
		}
		locked, why := a.opts.TaintLock.Gate(ctx, call, decision)
		if locked == sp.DecisionDeny && why != "" && call.unattendedProbe() {
			if decision == sp.DecisionDeny && reason != "" {
				why = oneLine(reason, 100) + "; " + why
			}
			return sp.DecisionDeny, why, ErrProbeActionDenied
		}
		if s := stricter(decision, locked); s != decision {
			decision, reason = s, why
		} else if decision == sp.DecisionAsk && locked == decision && why != "" {
			// Leave space for the lock explanation in the displayed reason.
			reason = oneLine(reason, 100) + "; " + why
		}
	}
	if reason == "" {
		reason = "policy decision: " + string(decision)
	}
	return decision, reason, nil
}

// approve asks the broker about card and audits the answer. It returns
// ToolOK only for an approval given at (at least) the tier the card
// requires.
func (a *Agent) approve(ctx context.Context, ev *ToolEvent, target string, card approval.EffectCard, scope authority.GrantScope, reason string) (digest string, status ToolStatus, detail string, resumedID string) {
	digest, err := a.opts.Authority.ScopeDigest(ctx, scope)
	if err != nil {
		return digest, ToolError, "could not bind the approval to this action: " + err.Error(), ""
	}
	req := approval.Request{
		ID: newID(), Card: card, Reason: oneLine(reason, 1024), GrantDigest: digest,
		ExpiresAt: a.opts.Now().Add(approvalWindow),
	}
	if a.opts.ResumeApproval != nil {
		id, err := a.opts.ResumeApproval(ctx, req)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, approval.ErrOperatorCancelled) {
				return digest, ToolCancelled, "the turn was cancelled while waiting for approval", ""
			}
			return digest, ToolDeferred, "could not verify the queued approval", ""
		}
		if id != "" {
			return digest, ToolOK, "", id
		}
	}
	// The advisor sees a copy and only ever sets Advice.
	req.Advice = a.advise(ctx, card, req.Reason)
	a.emit(Event{Kind: EventApprovalRequested, Approval: &ApprovalEvent{CallID: ev.CallID, Request: req}})
	dec, err := a.opts.Broker.Decide(ctx, req)
	if errors.Is(err, approval.ErrOperatorCancelled) {
		dec.Outcome = approval.Cancelled
	} else if err != nil && dec.Outcome == approval.Approved {
		dec.Outcome = approval.Rejected
	}
	if dec.Outcome == "" {
		dec.Outcome = approval.Rejected
	}
	required := max(approval.EffectiveTier(req.Card), approval.Tier1)
	underTier := dec.Outcome == approval.Approved && dec.Tier < required
	a.emit(Event{Kind: EventApprovalDecided, Approval: &ApprovalEvent{CallID: ev.CallID, Request: req, Decision: dec}})
	auditReason := req.Reason
	if underTier {
		auditReason = fmt.Sprintf("refused: approval at Tier %d is below the required Tier %d; %s", dec.Tier, required, auditReason)
	}
	auditErr := a.opts.Authority.Audit(context.WithoutCancel(ctx), authority.AuditEvent{
		Time: a.opts.Now(), Kind: authority.AuditApprovalDecided, ActionKind: card.Action,
		Target: target, Decision: string(dec.Outcome), Reason: auditReason,
		Tier: dec.Tier.String(), Channel: dec.Channel,
	})
	switch {
	case ctx.Err() != nil || dec.Outcome == approval.Cancelled:
		return digest, ToolCancelled, "the turn was cancelled while waiting for approval", ""
	case a.opts.ResumeApproval != nil && err != nil:
		ev.approvalErr = err
		return digest, ToolDeferred, "could not queue the approval", ""
	case dec.Outcome == approval.Deferred:
		return digest, ToolDeferred, "this action requires operator approval and no operator is present", ""
	case dec.Outcome != approval.Approved:
		detail := "rejected by the operator"
		if dec.Note != "" {
			detail += " (" + dec.Note + ")"
		}
		if err != nil {
			detail += ": " + err.Error()
		}
		return digest, ToolRejected, detail, ""
	case underTier:
		return digest, ToolError, fmt.Sprintf("not run: the approval was given at Tier %d but this action requires Tier %d", dec.Tier, required), ""
	case auditErr != nil:
		return digest, ToolError, "not run: the approval could not be recorded in the audit log", ""
	}
	return digest, ToolOK, "", ""
}

// taintLockWarning is the note an approval reason gets when approving the
// action would taint a clean unattended run: from then on the taint lock
// denies every later change in the run (quality review I7c).
func (a *Agent) taintLockWarning(label string) string {
	if label == "" || !a.opts.Unattended || a.opts.TaintLock == nil || len(a.taint.snapshot()) > 0 {
		return ""
	}
	return "; approving it taints this unattended run (" + oneLine(label, 80) + "). The taint lock then blocks later file and system changes, network access, remote calls, and scheduling. Policy-allowed memory writes may still be stored as untrusted."
}

func (a *Agent) stopForApproval(ev *ToolEvent, status ToolStatus) error {
	switch {
	case status == ToolCancelled:
		return approval.ErrOperatorCancelled
	case a.opts.ResumeApproval != nil && status == ToolDeferred:
		if ev.approvalErr != nil {
			return errors.Join(ErrApprovalDeferred, ev.approvalErr)
		}
		return ErrApprovalDeferred
	}
	return nil
}

// genericCard builds the card for a generic tool: the tool's own Reviewer
// card when it has one, otherwise a conservative card (unknown
// reversibility, hence Tier 2) showing the full arguments. Confinement and
// target verification are cleared: the loop cannot verify them for these
// tools. A tool's dry-run claim survives only when every effect is
// read-class, which is what Tier 0 requires anyway.
func (a *Agent) genericCard(tool tools.Tool, display string, reviewed *approval.EffectCard, effects []sp.Effect) approval.EffectCard {
	name := tool.Name()
	var card approval.EffectCard
	if reviewed != nil {
		card = *reviewed
	} else {
		card = approval.EffectCard{
			Summary: name + " (no structured preview available)",
			Command: secrets.Mask(display),
		}
	}
	card.Action = name
	card.Confined = false
	// A fleet call's card names the hosts it reaches (never verified, PROD
	// when a host is); any other generic call acts on the session host.
	remote := card.Target
	card.Target = approval.Target{Host: a.opts.Host}
	_, fleet := tool.(*tools.RecoveryFleetTool)
	fleet = fleet && reviewed != nil && remote.Host != "" && remote.Host != "localhost" && remote.Host != a.opts.Host
	if fleet {
		card.Target = approval.Target{Host: remote.Host, Environment: remote.Environment}
	}
	card.DryRun = card.DryRun && readOnly(effects)
	// Show exactly the effects the grant binds.
	card.Effects = effects
	switch tool.(type) {
	case *tools.RecoveryManageTool, *tools.RecoveryFleetTool:
	default:
		card.Operation = nil
	}
	if fleet {
		return a.finalizeRemoteCard(card)
	}
	return a.finalizeCard(card)
}

// verifiedRead reports whether a generic call may run on a policy allow
// with no prompt: every effect is read-class and the call cannot change
// state, as the tool's code declares (a local read-only tool, or a read
// action of a mixed tool) or its reviewed card proves (a dry run).
func verifiedRead(tool tools.Tool, args json.RawMessage, effects []sp.Effect, card approval.EffectCard) bool {
	if !readOnly(effects) {
		return false
	}
	if card.DryRun || tools.IsLocalReadOnly(tool) {
		return true
	}
	rc, ok := tool.(tools.ReadOnlyCall)
	return ok && rc.ReadOnlyCall(args)
}

func readOnly(effects []sp.Effect) bool {
	if len(effects) == 0 {
		return false
	}
	for _, e := range effects {
		if e.Setting != sp.SettingReadCommands {
			return false
		}
	}
	return true
}

// finalizeCard attaches the session taint and fixes the tier: an ask always
// prompts (at least Tier 1), and the plan 2.7 floor applies.
func (a *Agent) finalizeCard(card approval.EffectCard) approval.EffectCard {
	if card.Target.Host == "" || card.Target.Host == "localhost" {
		card.Target.Host = a.opts.Host
	}
	card.Target.Environment = a.opts.Environment
	card.Target.Verified = a.opts.TargetVerified && card.Target.Host == a.opts.Host
	return a.finalizeTier(card)
}

// finalizeRemoteCard finalizes a card whose target is other hosts (a fleet
// call): it keeps their name and environment and is never verified. A PROD
// or suspicious session environment still sets Tier 2, without lending the
// targets its badge.
func (a *Agent) finalizeRemoteCard(card approval.EffectCard) approval.EffectCard {
	card.Target.Verified = false
	if prod, suspicious := approval.ClassifyEnvironment(a.opts.Environment); prod || suspicious {
		card.Tier = approval.Tier2
	}
	return a.finalizeTier(card)
}

func (a *Agent) finalizeTier(card approval.EffectCard) approval.EffectCard {
	card.Taint = a.taint.snapshot()
	card.Tier = max(card.Tier, approval.Tier1)
	if card.SalientTarget == "" {
		card.SalientTarget = approval.SalientTarget(card)
	}
	card.Tier = approval.EffectiveTier(card)
	return card
}

func (a *Agent) genericScope(name string, args json.RawMessage, effects []sp.Effect) authority.GrantScope {
	return authority.GrantScope{
		AnalyzerVersion: GenericAnalyzerVersion,
		ActionKind:      name,
		Host:            a.opts.Host,
		Principal:       a.opts.Principal,
		Cwd:             a.opts.WorkDir,
		EffectDigest:    effectDigest(effects),
		Payload:         bytes.Clone(args),
	}
}

// effectDigest hashes the canonical JSON encoding of effects (struct field
// order is fixed, so equal effect lists hash equally).
func plannedEffectDigest(effects, plan string) string {
	sum := sha256.Sum256([]byte("reviewed-plan/v1:" + effects + ":" + plan))
	return hex.EncodeToString(sum[:])
}

func effectDigest(effects []sp.Effect) string {
	data, _ := json.Marshal(effects)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// refuse reports a Precheck/Preflight/Effects/Review failure: a refusal
// wrapping tools.ErrNotApprovable is final; anything else is an argument
// error. Neither reaches an approval card.
func (a *Agent) refuse(ctx context.Context, ev *ToolEvent, target string, err error) string {
	if errors.Is(err, tools.ErrNotApprovable) {
		a.audit(ctx, authority.AuditToolDenied, ev.Name, target, "refused", err.Error())
		return a.finish(ev, ToolRefused, err.Error())
	}
	return a.finish(ev, ToolError, "invalid arguments: "+err.Error())
}

func (a *Agent) audit(ctx context.Context, kind, action, target, decision, reason string) {
	err := a.opts.Authority.Audit(context.WithoutCancel(ctx), authority.AuditEvent{
		Time: a.opts.Now(), Kind: kind, ActionKind: action, Target: target, Decision: decision, Reason: reason,
	})
	if err != nil {
		a.emit(Event{Kind: EventNotice, Text: oneLine("audit event not recorded: "+err.Error(), 300)})
	}
}

// finish reports a call that did not run (or did not run successfully)
// and returns the model-facing message.
func (a *Agent) finish(ev *ToolEvent, status ToolStatus, detail string) string {
	ev.Status, ev.Detail = status, oneLine(detail, 300)
	a.emitTool(EventToolFinished, ev)
	detail = clip(secrets.Mask(detail), maxDetailToModel)
	var body string
	switch status {
	case ToolRefused:
		body = "refused: " + detail + "\nNo approval can allow this call; do not retry it."
	case ToolDenied:
		body = "denied by the security policy: " + detail + "\nDo not try to achieve the same effect another way."
	case ToolRejected:
		body = "not run: " + detail + "."
	case ToolDeferred:
		if a.opts.ResumeApproval != nil {
			body = "not run: " + detail
			break
		}
		body = "not run: this action requires operator approval and no operator is present. Nothing was queued. Tell the user the action was skipped and needs an attended run."
	case ToolCancelled, ToolSkipped:
		body = "not run: " + detail
	default:
		body = "error: " + detail
	}
	return wrapResult(ev.Name, status, "", false, body)
}

// synthetic answers a call the loop will not dispatch (the turn was
// cancelled, a limit was reached, an earlier tool crashed), with the same
// started/finished event pair every call gets.
func (a *Agent) synthetic(call provider.ToolCall, status ToolStatus, detail string) string {
	ev := &ToolEvent{CallID: oneLine(call.ID, 128), Name: oneLine(call.Name, 64)}
	if args, err := normalizeArgs(call.Arguments); err == nil {
		ev.Summary = oneLine(describeArgs(args), 200)
	}
	a.emitTool(EventToolStarted, ev)
	return a.finish(ev, status, detail)
}

// finishRun records a tool's result: masked, bounded, framed, and its taint
// added to the session record. A crashed tool is audited and ends the turn.
func (a *Agent) finishRun(ctx context.Context, ev *ToolEvent, name string, res tools.Result, err error) (string, error) {
	var crash *panicError
	if errors.As(err, &crash) {
		a.audit(ctx, authority.AuditToolCrashed, name, ev.Summary, "crashed", fmt.Sprintf("panic: %v", crash.value))
		ev.Status, ev.Detail = ToolCrashed, crash.Error()
		a.emitTool(EventToolFinished, ev)
		body := "error: the tool crashed; its outcome is unknown. Do not retry it; tell the user what was attempted and that its effect must be checked."
		return wrapResult(name, ToolCrashed, "", false, body), ErrToolCrashed
	}
	a.recordTaint(res.Taint)
	out, cut := boundOutput(res.Output, a.opts.MaxOutputBytes)
	ev.Bytes, ev.Lines, ev.Truncated = len(out), countLines(out), cut || res.Truncated
	ev.Taint = oneLine(res.Taint, 256)
	status := ToolOK
	if res.Failed {
		status = ToolFailed
		detail := res.FailDetail
		if strings.TrimSpace(detail) == "" {
			detail = "the action did not succeed"
		}
		ev.Detail = oneLine(detail, 300)
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += "[the action ran but did not succeed: " + clip(secrets.Mask(detail), 300) + "]"
	}
	if err != nil {
		status = ToolError
		switch {
		case ctx.Err() != nil:
			status = ToolCancelled
		case errors.Is(err, tools.ErrNotApprovable):
			status = ToolRefused
		}
		ev.Detail = oneLine(err.Error(), 300)
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += "error: " + clip(secrets.Mask(err.Error()), maxDetailToModel)
	}
	ev.Status = status
	a.emitTool(EventToolFinished, ev)
	return wrapResult(name, status, res.Taint, ev.Truncated, out), nil
}

func (a *Agent) recordTaint(label string) {
	if label != "" && a.taint.add(label, a.opts.Now()) {
		a.emit(Event{Kind: EventNotice, Text: oneLine(taintNotice(label, a.opts.TaintLock != nil), 300)})
	}
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	n := strings.Count(s, "\n")
	if !strings.HasSuffix(s, "\n") {
		n++
	}
	return n
}

// normalizeArgs accepts exactly one JSON object and returns it trimmed; an
// empty argument string (sent by some providers for tools without
// parameters) means {}. It rejects what parsers disagree about: duplicate
// keys at any depth, keys in one object that differ only by case, invalid
// UTF-8 and data after the object.
func normalizeArgs(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	switch {
	case len(trimmed) == 0:
		return json.RawMessage(`{}`), nil
	case len(trimmed) > maxArgsBytes:
		return nil, fmt.Errorf("arguments larger than %d bytes", maxArgsBytes)
	case !utf8.Valid(trimmed):
		return nil, errors.New("arguments are not valid UTF-8")
	case trimmed[0] != '{':
		return nil, errors.New("arguments must be a single JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	fold := cases.Fold()
	if _, err := dec.Token(); err != nil {
		return nil, errors.New("arguments must be a single JSON object")
	}
	if err := checkObject(dec, fold, 1); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("arguments must be a single JSON object with nothing after it")
	}
	return json.RawMessage(trimmed), nil
}

// checkObject walks the members of an object whose '{' was just read.
func checkObject(dec *json.Decoder, fold cases.Caser, depth int) error {
	if depth > maxArgsDepth {
		return fmt.Errorf("arguments nest deeper than %d levels", maxArgsDepth)
	}
	seen := map[string]string{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return errors.New("arguments must be a single JSON object")
		}
		key, ok := tok.(string)
		if !ok {
			return errors.New("arguments must be a single JSON object")
		}
		folded := fold.String(key)
		if prev, dup := seen[folded]; dup {
			if prev == key {
				return fmt.Errorf("duplicate key %q", clip(key, 64))
			}
			return fmt.Errorf("keys %q and %q differ only by case", clip(prev, 64), clip(key, 64))
		}
		seen[folded] = key
		if err := checkValue(dec, fold, depth); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return errors.New("arguments must be a single JSON object")
	}
	return nil
}

func checkValue(dec *json.Decoder, fold cases.Caser, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return errors.New("arguments must be a single JSON object")
	}
	switch tok {
	case json.Delim('{'):
		return checkObject(dec, fold, depth+1)
	case json.Delim('['):
		if depth+1 > maxArgsDepth {
			return fmt.Errorf("arguments nest deeper than %d levels", maxArgsDepth)
		}
		for dec.More() {
			if err := checkValue(dec, fold, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return errors.New("arguments must be a single JSON object")
		}
	}
	return nil
}

// rejectedArgs is the placeholder kept in history for a call whose
// arguments were refused, so an oversized payload does not keep filling the
// context. It stays a valid JSON object for every provider's wire format.
func rejectedArgs(raw json.RawMessage, err error) json.RawMessage {
	note, _ := json.Marshal(map[string]string{
		"harness_note": clip(fmt.Sprintf("arguments removed by the harness (%d bytes): %v", len(raw), err), 300),
	})
	return note
}

// describeArgs renders arguments in full for cards and audit records: the
// command for shell-like tools, compact JSON otherwise.
func describeArgs(args json.RawMessage) string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(args, &fields) == nil && len(fields) == 1 {
		var command string
		if raw, ok := fields["command"]; ok && json.Unmarshal(raw, &command) == nil {
			return command
		}
	}
	var compact bytes.Buffer
	if json.Compact(&compact, args) != nil {
		return ""
	}
	return compact.String()
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
