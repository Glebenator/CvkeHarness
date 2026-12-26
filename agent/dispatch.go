// Validates tool calls, evaluates policy, obtains approval, and dispatches tool execution.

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

const GenericAnalyzerVersion = "agent-generic/2"

const (
	maxArgsBytes       = 256 << 10
	maxArgsDepth       = 64
	maxDetailToModel   = 2048
	reviewedPlanMargin = time.Minute
)

var ErrToolCrashed = errors.New("agent: a tool crashed; its outcome is unknown")

const replayDivergedDetail = "not run: this resumed run did not repeat the actions it already ran in the same order; it was stopped so nothing runs twice"

type shellContract interface {
	Preflight(args json.RawMessage) (tools.ShellReview, error)
}

func (a *Agent) dispatch(ctx context.Context, call provider.ToolCall) (string, error) {
	ev := &ToolEvent{CallID: oneLine(call.ID, 128), Name: oneLine(call.Name, 64)}
	tool, ok := a.opts.Registry.Get(call.Name)
	if !ok {
		a.transcript.addCall(call.Name, string(call.Arguments))
		a.emitTool(EventToolStarted, ev)
		a.audit(ctx, authority.AuditToolDenied, call.Name, "", "refused", "unknown tool")
		return a.finish(ev, ToolError, fmt.Sprintf("unknown tool %q; available tools: %s", ev.Name, strings.Join(a.opts.Registry.Names(), ", "))), nil
	}
	args, err := normalizeArgs(call.Arguments)
	if err != nil {
		a.transcript.addCall(tool.Name(), string(call.Arguments))
		a.emitTool(EventToolStarted, ev)
		return a.finish(ev, ToolError, "invalid arguments: "+err.Error()), nil
	}
	display := describeArgs(args)
	a.transcript.addCall(tool.Name(), display)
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

func (a *Agent) preapprovalGate() func(sp.Effect) bool {
	policy := a.opts.Authority.Policy()
	tainted := len(a.taint.snapshot()) > 0
	return func(e sp.Effect) bool {
		if tainted && e.Setting == sp.SettingNetworkAccess {
			return false
		}
		return policy.Evaluate([]sp.Effect{e}).Decision == sp.DecisionAllow
	}
}

func (a *Agent) dispatchGeneric(ctx context.Context, tool tools.Tool, args json.RawMessage, display string, ev *ToolEvent) (string, error) {
	ctx = tools.WithPreapprovalGate(ctx, a.preapprovalGate())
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
	var unapproved, diverged error
	silent := false
	if a.quietEdit(effects, card) {
		decision, silent = sp.DecisionAllow, true
		if diverged = a.replayGate(); diverged == nil {
			unapproved = a.auditAllowedChange(ctx, ev, tool.Name(), display, projectEditReason)
		}
	} else if decision == sp.DecisionAllow && !verifiedRead(tool, args, effects, card) {
		if ok, floor := a.allowedChange(tool.Name(), effects, card); ok {
			silent = true
			if diverged = a.replayGate(); diverged == nil {
				unapproved = a.auditAllowedChange(ctx, ev, tool.Name(), display, allowedChangeReason)
			}
		} else if floor != "" {
			decision, reason = sp.DecisionAsk, floor
		} else {
			decision, reason = sp.DecisionAsk, "the policy allows "+tool.Name()+", but only confined reads and dry runs run without approval"
		}
	}
	if decision == sp.DecisionAsk && diverged == nil {
		diverged = a.replayGate()
	}
	ev.Decision = string(decision)
	a.emitTool(EventToolStarted, ev)
	if diverged != nil {
		return a.finish(ev, ToolError, replayDivergedDetail), diverged
	}
	if unapproved != nil {
		return a.finish(ev, ToolError, unapproved.Error()), nil
	}
	runCtx := func() context.Context {
		if card.PlanDigest == "" {
			return ctx
		}
		return tools.WithReviewedPlan(ctx, args, card.PlanDigest, a.opts.Now, a.opts.GrantTTL+reviewedPlanMargin)
	}
	if decision == sp.DecisionAllow {
		if _, queued := a.opts.Broker.(approvedActionJournal); queued && silent {
			return a.runApprovedAction(runCtx(), tool, args, ev, "")
		}
		return a.runTool(runCtx(), tool, args, ev)
	}

	scope := a.genericScope(tool.Name(), args, effects)
	if card.PlanDigest != "" {
		scope.EffectDigest = plannedEffectDigest(scope.EffectDigest, card.PlanDigest)
	}
	digest, status, detail, resumedID := a.approve(ctx, ev, display, card, scope, reason, a.typedCall(effects))
	if status != ToolOK {
		return a.finish(ev, status, detail), a.stopForApproval(ev, status)
	}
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
	return a.runApprovedAction(tools.WithGrantRequired(runCtx()), tool, args, ev, grant.ID)
}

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
		ev.Confinement = confinement(review)
		if err != nil {
			start()
			return a.refuse(ctx, ev, display, err), nil
		}
		decision, reason, stop := a.decideShell(ctx, tool.Name(), args, review)
		runCtx := ctx
		ev.Unapproved, ev.Review = "", ""
		var unapproved, diverged error
		silent := a.sandboxed(review)
		if silent {
			diverged = a.replayGate()
		}
		if review.NeedsApproval && decision == sp.DecisionAllow {
			card := review.Card
			card.Operation = nil
			if ok, floor := a.allowedChange(tool.Name(), review.Assessment.Effects, a.finalizeCard(card, shellCall(review).person)); ok {
				silent = true
				if diverged = a.replayGate(); diverged == nil {
					unapproved = a.auditAllowedChange(ctx, ev, tool.Name(), display, allowedChangeReason)
				}
				runCtx = tools.WithAllowedChange(ctx, review.ExecutionDigest)
			} else if floor != "" {
				decision, reason = sp.DecisionAsk, floor
			} else {
				decision, reason = sp.DecisionAsk, "the command needs approval to run ("+review.Card.Summary+")"
			}
		}
		if decision == sp.DecisionAsk && diverged == nil {
			diverged = a.replayGate()
		}
		ev.Decision = string(decision)
		start()
		if diverged != nil {
			return a.finish(ev, ToolError, replayDivergedDetail), diverged
		}
		if unapproved != nil {
			return a.finish(ev, ToolError, unapproved.Error()), nil
		}
		switch decision {
		case sp.DecisionAllow:
			if _, queued := a.opts.Broker.(approvedActionJournal); queued && silent {
				return a.runApprovedAction(runCtx, tool, args, ev, "")
			}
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
		digest, status, detail, resumedID := a.approve(ctx, ev, display, a.finalizeCard(review.Card, shellCall(review).person), review.Scope, reason, shellCall(review))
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
		a.revoke(ctx, grant.ID)
		if errors.Is(err, shell.ErrApprovalRequired) && drifted(attempt) {
			continue
		}
		return a.finishRun(ctx, ev, tool.Name(), res, err)
	}
}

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

func (a *Agent) emitTool(kind EventKind, ev *ToolEvent) {
	if kind == EventToolFinished {
		a.transcript.finishCall(ev.Status)
	}
	c := *ev
	a.emit(Event{Kind: kind, Tool: &c})
}

type panicError struct {
	value any
	stack []byte
}

func (e *panicError) Error() string { return "the tool crashed; its outcome is unknown" }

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

func (a *Agent) decide(ctx context.Context, name string, args json.RawMessage, effects []sp.Effect) (sp.Decision, string, error) {
	if reason := a.disaster(effects); reason != "" {
		return sp.DecisionDeny, reason, nil
	}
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
			reason = oneLine(reason, 100) + "; " + why
		}
	}
	if reason == "" {
		reason = "policy decision: " + string(decision)
	}
	return decision, reason, nil
}

func (a *Agent) approve(ctx context.Context, ev *ToolEvent, target string, card approval.EffectCard, scope authority.GrantScope, reason string, call autoCall) (digest string, status ToolStatus, detail string, resumedID string) {
	digest, err := a.opts.Authority.ScopeDigest(ctx, scope)
	if err != nil {
		return digest, ToolError, "could not bind the approval to this action: " + err.Error(), ""
	}
	call.action, call.binding = callKeys(scope)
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
	if status, detail := a.autoApprove(ctx, ev, target, &req, call); status != "" {
		return digest, status, detail, ""
	}
	if req.Advice == "" {
		req.Advice = a.advise(ctx, card, req.Reason)
	}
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
		a.noteRejected(call.action)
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
	a.noteApproved(call.action)
	return digest, ToolOK, "", ""
}

func (a *Agent) taintLockWarning(label string) string {
	if label == "" || !a.opts.Unattended || a.opts.TaintLock == nil || len(a.taint.snapshot()) > 0 {
		return ""
	}
	return "; approving it taints this unattended run (" + oneLine(label, 80) + "). The taint lock then blocks later file and system changes, network access, remote calls, and scheduling. Policy-allowed memory writes may still be stored as untrusted."
}

func (a *Agent) stopForApproval(ev *ToolEvent, status ToolStatus) error {
	switch {
	case errors.Is(ev.approvalErr, ErrTokenBudget):
		return ev.approvalErr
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
	remote := card.Target
	card.Target = approval.Target{Host: a.opts.Host}
	_, fleet := tool.(*tools.RecoveryFleetTool)
	fleet = fleet && reviewed != nil && remote.Host != "" && remote.Host != "localhost" && remote.Host != a.opts.Host
	if fleet {
		card.Target = approval.Target{Host: remote.Host, Environment: remote.Environment}
	}
	card.DryRun = card.DryRun && readOnly(effects)
	card.Effects = effects
	switch tool.(type) {
	case *tools.RecoveryManageTool, *tools.RecoveryFleetTool:
	default:
		card.Operation = nil
	}
	person := shell.PersonReason(effects)
	if fleet {
		return a.finalizeRemoteCard(card, person)
	}
	return a.finalizeCard(card, person)
}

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

func (a *Agent) finalizeCard(card approval.EffectCard, person string) approval.EffectCard {
	if card.Target.Host == "" || card.Target.Host == "localhost" {
		card.Target.Host = a.opts.Host
	}
	card.Target.Environment = a.opts.Environment
	card.Target.Verified = a.opts.TargetVerified && card.Target.Host == a.opts.Host
	return a.finalizeTier(card, person)
}

func (a *Agent) finalizeRemoteCard(card approval.EffectCard, person string) approval.EffectCard {
	card.Target.Verified = false
	if prod, suspicious := approval.ClassifyEnvironment(a.opts.Environment); prod || suspicious {
		card.Tier = approval.Tier2
	}
	return a.finalizeTier(card, person)
}

func (a *Agent) finalizeTier(card approval.EffectCard, person string) approval.EffectCard {
	card.Taint = a.taint.snapshot()
	card.TaintShownOnly = card.Tainted() && a.auto() && person == "" && a.prodReason(card) == ""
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

func plannedEffectDigest(effects, plan string) string {
	sum := sha256.Sum256([]byte("reviewed-plan/v1:" + effects + ":" + plan))
	return hex.EncodeToString(sum[:])
}

func effectDigest(effects []sp.Effect) string {
	data, _ := json.Marshal(effects)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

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
	case ToolBlocked:
		body = "Blocked by the reviewer: " + strings.TrimRight(detail, ". ") + ". " + blockedAdvice
	case ToolCancelled, ToolSkipped:
		body = "not run: " + detail
	default:
		body = "error: " + detail
	}
	return wrapResult(ev.Name, status, "", false, body)
}

func (a *Agent) synthetic(call provider.ToolCall, status ToolStatus, detail string) string {
	ev := &ToolEvent{CallID: oneLine(call.ID, 128), Name: oneLine(call.Name, 64)}
	a.transcript.addCall(call.Name, string(call.Arguments))
	if args, err := normalizeArgs(call.Arguments); err == nil {
		ev.Summary = oneLine(describeArgs(args), 200)
	}
	a.emitTool(EventToolStarted, ev)
	return a.finish(ev, status, detail)
}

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
		notice := taintNotice(label, a.opts.TaintLock != nil)
		if a.reviewerDecides() {
			notice = autoTaintNotice(label)
		}
		a.emit(Event{Kind: EventNotice, Text: oneLine(notice, 300)})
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

func rejectedArgs(raw json.RawMessage, err error) json.RawMessage {
	note, _ := json.Marshal(map[string]string{
		"harness_note": clip(fmt.Sprintf("arguments removed by the harness (%d bytes): %v", len(raw), err), 300),
	})
	return note
}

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
