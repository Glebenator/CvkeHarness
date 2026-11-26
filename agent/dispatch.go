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
	"strings"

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
const GenericAnalyzerVersion = "agent-generic/1"

const (
	maxArgsBytes     = 256 << 10
	maxDetailToModel = 2048
)

// shellContract is the shell tool's own review-and-grant contract (see
// tools.ShellTool): the loop reviews and mints, Run consumes.
type shellContract interface {
	Preflight(args json.RawMessage) (tools.ShellReview, error)
}

// dispatch authorizes and runs one tool call and returns the tool message
// content for the model. This file is the only code in the process that
// calls Tool.Run (enforced by TestOnlyDispatcherRunsTools), and it only
// does so through execute, after one of these paths:
//
//   - Precheck (when implemented) refused nothing, Effects succeeded, and
//     the policy verdict (made stricter by the TaintLock) is allow; or
//   - the verdict is ask, the broker approved, and the Authority minted and
//     consumed a single-use grant for a freshly re-derived scope (generic
//     tools), or minted one that the shell tool's Run consumes itself.
func (a *Agent) dispatch(ctx context.Context, call provider.ToolCall) string {
	ev := &ToolEvent{CallID: oneLine(call.ID, 128), Name: oneLine(call.Name, 64)}
	tool, ok := a.opts.Registry.Get(call.Name)
	if !ok {
		a.emitTool(EventToolStarted, ev)
		a.audit(ctx, authority.AuditToolDenied, call.Name, "", "refused", "unknown tool")
		return a.finish(ev, ToolError, fmt.Sprintf("unknown tool %q; available tools: %s", ev.Name, strings.Join(a.opts.Registry.Names(), ", ")))
	}
	args, err := normalizeArgs(call.Arguments)
	if err != nil {
		a.emitTool(EventToolStarted, ev)
		return a.finish(ev, ToolError, "invalid arguments: "+err.Error())
	}
	ev.Summary = summarize(args)
	if sh, ok := tool.(shellContract); ok {
		return a.dispatchShell(ctx, call.ID, tool, sh, args, ev)
	}
	a.emitTool(EventToolStarted, ev)

	if pc, ok := tool.(tools.Prechecker); ok {
		if err := pc.Precheck(args); err != nil {
			return a.refuse(ctx, ev, err)
		}
	}
	effects, err := tool.Effects(args)
	if err != nil {
		return a.refuse(ctx, ev, err)
	}
	decision, reason := a.decide(ctx, tool.Name(), args, effects)
	ev.Decision = string(decision)
	switch decision {
	case sp.DecisionAllow:
		return a.runTool(ctx, tool, args, ev)
	case sp.DecisionAsk:
	default:
		a.audit(ctx, authority.AuditToolDenied, tool.Name(), ev.Summary, string(decision), reason)
		return a.finish(ev, ToolDenied, reason)
	}

	card, err := a.reviewCard(ctx, tool, args, effects)
	if err != nil {
		return a.finish(ev, ToolError, "could not build the approval preview: "+err.Error())
	}
	scope := a.genericScope(tool.Name(), args, effects)
	if status, detail := a.approve(ctx, call.ID, ev, card, scope, reason); status != ToolOK {
		return a.finish(ev, status, detail)
	}
	if _, err := a.opts.Authority.MintGrant(ctx, scope, a.opts.GrantTTL); err != nil {
		return a.finish(ev, ToolError, "could not record the approval grant: "+err.Error())
	}
	// Consume against a scope derived again from the arguments: if what
	// the effects describe changed since the review, the scopes differ,
	// nothing is consumed and nothing runs.
	fresh, err := tool.Effects(args)
	if err != nil {
		return a.refuse(ctx, ev, err)
	}
	consumed, err := a.opts.Authority.ConsumeGrant(ctx, a.genericScope(tool.Name(), args, fresh))
	if err != nil || !consumed {
		return a.finish(ev, ToolError, "not run: the approved action changed after it was reviewed or its grant could not be consumed")
	}
	return a.runTool(ctx, tool, args, ev)
}

// dispatchShell follows tools.ShellTool's contract: Preflight, then either
// Run directly (confined read the policy allows) or card, broker, MintGrant
// and Run, which consumes the grant itself. shell.ErrApprovalRequired means
// the reviewed state drifted: review again, at most once automatically.
func (a *Agent) dispatchShell(ctx context.Context, callID string, tool tools.Tool, sh shellContract, args json.RawMessage, ev *ToolEvent) string {
	for attempt := 0; ; attempt++ {
		review, err := sh.Preflight(args)
		if review.Card.Confined {
			ev.Confinement = "confined"
		} else {
			ev.Confinement = "unconfined"
		}
		if attempt == 0 {
			a.emitTool(EventToolStarted, ev)
		}
		if err != nil {
			return a.refuse(ctx, ev, err)
		}
		decision, reason := a.decide(ctx, tool.Name(), args, review.Assessment.Effects)
		if review.NeedsApproval && decision == sp.DecisionAllow {
			decision, reason = sp.DecisionAsk, "the command needs approval to run ("+review.Card.Summary+")"
		}
		ev.Decision = string(decision)
		switch decision {
		case sp.DecisionAllow:
			return a.runTool(ctx, tool, args, ev)
		case sp.DecisionAsk:
		default:
			a.audit(ctx, authority.AuditToolDenied, tool.Name(), ev.Summary, string(decision), reason)
			return a.finish(ev, ToolDenied, reason)
		}
		if status, detail := a.approve(ctx, callID, ev, a.finalizeCard(review.Card), review.Scope, reason); status != ToolOK {
			return a.finish(ev, status, detail)
		}
		if review.NeedsApproval {
			if _, err := a.opts.Authority.MintGrant(ctx, review.Scope, a.opts.GrantTTL); err != nil {
				return a.finish(ev, ToolError, "could not record the approval grant: "+err.Error())
			}
		}
		res, err := a.execute(ctx, tool, args)
		if errors.Is(err, shell.ErrApprovalRequired) && attempt == 0 {
			a.emit(Event{Kind: EventNotice, Text: "the command's reviewed state changed before it ran; asking again"})
			continue
		}
		return a.finishRun(ctx, ev, tool.Name(), res, err)
	}
}

// emitTool sends a copy of ev, so observers may keep it.
func (a *Agent) emitTool(kind EventKind, ev *ToolEvent) {
	c := *ev
	a.emit(Event{Kind: kind, Tool: &c})
}

// execute is the single call site of Tool.Run.
func (a *Agent) execute(ctx context.Context, tool tools.Tool, args json.RawMessage) (tools.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, a.opts.ToolTimeout)
	defer cancel()
	return tool.Run(ctx, args)
}

func (a *Agent) runTool(ctx context.Context, tool tools.Tool, args json.RawMessage, ev *ToolEvent) string {
	res, err := a.execute(ctx, tool, args)
	return a.finishRun(ctx, ev, tool.Name(), res, err)
}

// decide evaluates effects under the current policy, then lets the
// TaintLock make the decision stricter (never laxer).
func (a *Agent) decide(ctx context.Context, name string, args json.RawMessage, effects []sp.Effect) (sp.Decision, string) {
	verdict := a.opts.Authority.Policy().Evaluate(effects)
	decision, reason := verdict.Decision, strings.Join(verdict.Reasons, "; ")
	if a.opts.TaintLock != nil {
		locked, why := a.opts.TaintLock.Gate(ctx, TaintCall{
			Tool: name, Args: bytes.Clone(args), Effects: append([]sp.Effect(nil), effects...),
			Taint: a.taint.snapshot(), Unattended: a.opts.Unattended,
		}, decision)
		if s := stricter(decision, locked); s != decision {
			decision, reason = s, why
		}
	}
	if reason == "" {
		reason = "policy decision: " + string(decision)
	}
	return decision, reason
}

// approve asks the broker about card and audits the answer. It returns
// ToolOK only for an approval.
func (a *Agent) approve(ctx context.Context, callID string, ev *ToolEvent, card approval.EffectCard, scope authority.GrantScope, reason string) (ToolStatus, string) {
	digest, err := a.opts.Authority.ScopeDigest(ctx, scope)
	if err != nil {
		return ToolError, "could not bind the approval to this action: " + err.Error()
	}
	req := approval.Request{
		ID: newID(), Card: card, Reason: oneLine(reason, 1024), GrantDigest: digest,
		ExpiresAt: a.opts.Now().Add(approvalWindow),
	}
	// The advisor sees a copy and only ever sets Advice.
	req.Advice = a.advise(ctx, card, req.Reason)
	a.emit(Event{Kind: EventApprovalRequested, Approval: &ApprovalEvent{CallID: ev.CallID, Request: req}})
	dec, err := a.opts.Broker.Decide(ctx, req)
	if err != nil && dec.Outcome == approval.Approved {
		dec.Outcome = approval.Rejected
	}
	if dec.Outcome == "" {
		dec.Outcome = approval.Rejected
	}
	a.emit(Event{Kind: EventApprovalDecided, Approval: &ApprovalEvent{CallID: ev.CallID, Request: req, Decision: dec}})
	auditErr := a.opts.Authority.Audit(context.WithoutCancel(ctx), authority.AuditEvent{
		Time: a.opts.Now(), Kind: authority.AuditApprovalDecided, ActionKind: card.Action,
		Target: ev.Summary, Decision: string(dec.Outcome), Reason: req.Reason,
	})
	switch {
	case ctx.Err() != nil:
		return ToolCancelled, "the turn was cancelled while waiting for approval"
	case dec.Outcome == approval.Deferred:
		return ToolDeferred, "queued for operator approval"
	case dec.Outcome != approval.Approved:
		detail := "rejected by the operator"
		if dec.Note != "" {
			detail += " (" + dec.Note + ")"
		}
		if err != nil {
			detail += ": " + err.Error()
		}
		return ToolRejected, detail
	case auditErr != nil:
		return ToolError, "not run: the approval could not be recorded in the audit log"
	}
	return ToolOK, ""
}

// reviewCard builds the card for a generic tool: the tool's own Reviewer
// card when it has one, otherwise a conservative card (unknown
// reversibility, hence Tier 2). Confinement and dry-run evidence and target
// verification are cleared: the loop cannot verify them for these tools.
func (a *Agent) reviewCard(ctx context.Context, tool tools.Tool, args json.RawMessage, effects []sp.Effect) (approval.EffectCard, error) {
	var card approval.EffectCard
	if r, ok := tool.(tools.Reviewer); ok {
		c, err := r.Review(ctx, args)
		if err != nil {
			return card, err
		}
		card = c
	} else {
		card = approval.EffectCard{
			Summary: tool.Name() + " (no structured preview available)",
			Command: summarize(args),
		}
	}
	card.Action = tool.Name()
	card.Confined, card.DryRun, card.Target.Verified = false, false, false
	// Show exactly the effects the grant binds.
	card.Effects = effects
	if card.Target.Host == "" {
		card.Target.Host = a.opts.Host
	}
	return a.finalizeCard(card), nil
}

// finalizeCard attaches the session taint and fixes the tier: an ask always
// prompts (at least Tier 1), and the plan 2.7 floor applies.
func (a *Agent) finalizeCard(card approval.EffectCard) approval.EffectCard {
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
func effectDigest(effects []sp.Effect) string {
	data, _ := json.Marshal(effects)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// refuse reports a Precheck/Preflight/Effects failure: a refusal wrapping
// tools.ErrNotApprovable is final; anything else is an argument error.
// Neither reaches an approval card.
func (a *Agent) refuse(ctx context.Context, ev *ToolEvent, err error) string {
	if errors.Is(err, tools.ErrNotApprovable) {
		a.audit(ctx, authority.AuditToolDenied, ev.Name, ev.Summary, "refused", err.Error())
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
		body = "not run: queued for operator approval. Tell the user the action is waiting for approval."
	case ToolCancelled:
		body = "not run: " + detail
	default:
		body = "error: " + detail
	}
	return wrapResult(ev.Name, status, "", false, body)
}

// finishRun records a tool's result: masked, bounded, framed, and its taint
// added to the session record.
func (a *Agent) finishRun(ctx context.Context, ev *ToolEvent, name string, res tools.Result, err error) string {
	if res.Taint != "" {
		a.taint.add(res.Taint, a.opts.Now())
	}
	out, cut := boundOutput(res.Output, a.opts.MaxOutputBytes)
	ev.Bytes, ev.Lines, ev.Truncated = len(out), countLines(out), cut || res.Truncated
	ev.Taint = oneLine(res.Taint, 256)
	status := ToolOK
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
	return wrapResult(name, status, res.Taint, ev.Truncated, out)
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

// normalizeArgs accepts one JSON object; an empty argument string (sent by
// some providers for tools without parameters) means {}.
func normalizeArgs(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	switch {
	case len(trimmed) == 0:
		return json.RawMessage(`{}`), nil
	case len(trimmed) > maxArgsBytes:
		return nil, fmt.Errorf("arguments larger than %d bytes", maxArgsBytes)
	case trimmed[0] != '{' || !json.Valid(trimmed):
		return nil, errors.New("arguments must be a single JSON object")
	}
	return raw, nil
}

// summarize renders arguments as one short display line: the command for
// shell-like tools, compact JSON otherwise.
func summarize(args json.RawMessage) string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(args, &fields) == nil && len(fields) == 1 {
		var command string
		if raw, ok := fields["command"]; ok && json.Unmarshal(raw, &command) == nil {
			return oneLine(command, 200)
		}
	}
	var compact bytes.Buffer
	if json.Compact(&compact, args) != nil {
		return ""
	}
	return oneLine(compact.String(), 200)
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
