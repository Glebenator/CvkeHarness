// Decides calls in the auto profile: the always-blocked list, silent project work, the person's cards and the reviewer.

package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

const (
	maxBlocksInARow   = 3
	maxAdviceReason   = 500
	reviewerChannel   = "reviewer"
	noVerdictAdvice   = "Reviewer gave no verdict"
	alwaysBlocked     = "always blocked in auto mode: "
	projectEditReason = "a file change inside the project that can be undone (auto profile), no approval"
	blockedAdvice     = "Do not try to reach the same result another way. Continue with other work or tell the user what you need."

	autoReviewPrompt  = "- Actions that change more than the project are reviewed automatically before they run.\n"
	autoSandboxPrompt = "- Project commands run in a sandbox without network. Other actions are reviewed automatically before they run. " +
		"Use `access` on a shell call only to retry a command that the sandbox stopped.\n"
)

type autoState struct {
	mu       sync.Mutex
	inARow   int
	blocked  map[string]string
	released map[string]bool
	rejected map[string]bool
}

type autoCall struct {
	person          string
	facts           []string
	action, binding string
}

func callKeys(scope authority.GrantScope) (action, binding string) {
	args, err := canonicalArgs(scope.Payload)
	if err != nil {
		args = scope.Payload
	}
	action = stateKey(scope.ActionKind, string(args))
	return action, stateKey(scope.EffectDigest, action)
}

func stateKey(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (a *Agent) auto() bool { return a.opts.Authority.Policy().AutoReview() }

func (a *Agent) reviewerDecides() bool { return a.auto() && !a.opts.Unattended && !a.opts.NoOperator }

func (a *Agent) autoPrompt() string {
	switch {
	case !a.auto():
		return ""
	case sandbox.ProjectSupported:
		return autoSandboxPrompt
	}
	return autoReviewPrompt
}

func (a *Agent) homes() []string {
	set := a.opts.Protected
	if set == nil {
		host := protected.Host()
		set = &host
	}
	homes := []string{set.Home()}
	if real, err := filepath.EvalSymlinks(set.Home()); err == nil {
		homes = append(homes, real)
	}
	if u, err := user.Current(); err == nil && filepath.IsAbs(u.HomeDir) {
		homes = append(homes, u.HomeDir)
	}
	return homes
}

func (a *Agent) disaster(effects []sp.Effect) string {
	if !a.auto() {
		return ""
	}
	for _, home := range a.homes() {
		if reason := shell.Disaster(effects, home, a.opts.WorkDir); reason != "" {
			return alwaysBlocked + reason
		}
	}
	return ""
}

func (a *Agent) sandboxed(review tools.ShellReview) bool {
	return a.auto() && review.Route == shell.RouteSandbox && !review.NeedsApproval
}

func confinement(review tools.ShellReview) string {
	switch {
	case review.Card.Confined:
		return "confined"
	case review.Sandbox != "":
		return review.Sandbox
	}
	return "unconfined"
}

func (a *Agent) decideShell(ctx context.Context, name string, args json.RawMessage, review tools.ShellReview) (sp.Decision, string, error) {
	if !a.auto() {
		return a.decide(ctx, name, args, review.Assessment.Effects)
	}
	lockedRead := a.opts.Unattended && len(a.taint.snapshot()) > 0
	if a.sandboxed(review) || review.Route == shell.RouteRead && !review.NeedsApproval && !lockedRead {
		return sp.DecisionAllow, review.RouteReason, nil
	}
	decision, reason, stop := a.decide(ctx, name, args, review.Assessment.Effects)
	if decision == sp.DecisionAllow && review.NeedsApproval {
		return sp.DecisionAsk, cmp.Or(review.RouteReason, "the command needs approval to run"), stop
	}
	return decision, reason, stop
}

func (a *Agent) quietEdit(effects []sp.Effect, card approval.EffectCard) bool {
	if !a.auto() || tools.SnapshotChange(effects) || card.Reversibility != approval.Reversible && card.Reversibility != approval.Recoverable {
		return false
	}
	set := a.opts.Protected
	if set == nil {
		host := protected.Host()
		set = &host
	}
	return !slices.ContainsFunc(a.homes(), func(home string) bool {
		return !shell.PlainProjectEdit(effects, shell.Options{Dir: a.opts.WorkDir, Home: home, Protected: *set})
	})
}

func (a *Agent) typedCall(effects []sp.Effect) autoCall {
	return autoCall{
		person: shell.PersonReason(effects),
		facts:  []string{fmt.Sprintf("project folder: %q", secrets.Mask(a.opts.WorkDir))},
	}
}

func shellCall(review tools.ShellReview) autoCall {
	call := autoCall{facts: review.Facts}
	if review.Route != shell.RouteReview && review.Route != shell.RouteRead {
		call.person = cmp.Or(review.RouteReason, "the command has no route")
	}
	return call
}

func (a *Agent) autoApprove(ctx context.Context, ev *ToolEvent, target string, req *approval.Request, call autoCall) (ToolStatus, string) {
	if !a.reviewerDecides() {
		return "", ""
	}
	if why := a.personDecides(*req, call); why != "" {
		req.Reason = oneLine("you decide this one in auto mode: "+why+"; "+req.Reason, 1024)
		return "", ""
	}
	outcome, v, err := a.review(ctx, req.Card, call.facts)
	a.lastReview = &Review{Risk: v.Risk, Authorization: v.Authorization, Reason: v.Reason, Err: err}
	req.ExpiresAt = a.opts.Now().Add(approvalWindow)
	reason := oneLine(v.Reason, maxAdviceReason)
	record := func(decision string) error {
		return a.opts.Authority.Audit(context.WithoutCancel(ctx), authority.AuditEvent{
			Time: a.opts.Now(), Kind: authority.AuditApprovalDecided, ActionKind: req.Card.Action, Target: target,
			Decision: decision, Reason: v.Risk + "/" + v.Authorization + ": " + reason, Channel: reviewerChannel,
		})
	}
	switch {
	case ctx.Err() != nil || errors.Is(err, approval.ErrOperatorCancelled):
		return ToolCancelled, "the turn was cancelled during the review"
	case errors.Is(err, ErrTokenBudget):
		ev.approvalErr = ErrTokenBudget
		return ToolSkipped, "the turn reached its model token budget during the review"
	case err != nil:
		a.emit(Event{Kind: EventNotice, Text: oneLine(err.Error(), 300)})
		req.Advice = noVerdictAdvice
		return "", ""
	case outcome == reviewApprove:
		if err := record(string(approval.Approved)); err != nil {
			return ToolError, "not run: the approval could not be recorded in the audit log"
		}
		a.noteApproved(call.action)
		ev.Review = "approved by reviewer: " + reason
		return ToolOK, ""
	case outcome == reviewBlock:
		if err := record(string(ToolBlocked)); err != nil {
			a.emit(Event{Kind: EventNotice, Text: oneLine("audit event not recorded: "+err.Error(), 300)})
		}
		a.noteBlocked(ev.CallID, call.binding)
		ev.Review = "blocked by reviewer: " + reason
		return ToolBlocked, reason
	}
	req.Advice = "Reviewer: " + reason
	return "", ""
}

func (a *Agent) personDecides(req approval.Request, call autoCall) string {
	if a.takeReleased(call.binding) {
		return "you opened this blocked call"
	}
	if call.person != "" {
		return call.person
	}
	if reason := a.prodReason(req.Card); reason != "" {
		return reason
	}
	a.autoState.mu.Lock()
	defer a.autoState.mu.Unlock()
	if a.autoState.rejected[call.action] {
		return "you rejected the same call before"
	}
	if a.autoState.inARow >= maxBlocksInARow {
		return fmt.Sprintf("the reviewer blocked %d calls in a row", a.autoState.inARow)
	}
	return ""
}

func (a *Agent) prodReason(card approval.EffectCard) string {
	if !slices.ContainsFunc([]string{a.opts.Environment, card.Target.Environment}, func(env string) bool {
		prod, suspicious := approval.ClassifyEnvironment(env)
		return prod || suspicious
	}) {
		return ""
	}
	service := func(e sp.Effect) bool { return e.Setting == sp.SettingServiceChanges }
	changesService := func(c approval.Change) bool { return c.Kind == approval.ChangeService }
	if slices.ContainsFunc(card.Effects, service) || slices.ContainsFunc(card.Changes, changesService) {
		return "it changes a service and the target is PROD or has an unclear label"
	}
	reads := !slices.ContainsFunc(card.Effects, func(e sp.Effect) bool {
		return e.Setting != sp.SettingReadCommands && e.Setting != sp.SettingRemoteRead && e.Setting != sp.SettingNetworkAccess
	})
	if reads && len(card.Changes) == 0 || card.Reversibility == approval.Reversible || card.Reversibility == approval.Recoverable {
		return ""
	}
	return "it may not be possible to undo and the target is PROD or has an unclear label"
}

func (a *Agent) noteApproved(action string) {
	a.autoState.mu.Lock()
	defer a.autoState.mu.Unlock()
	a.autoState.inARow = 0
	delete(a.autoState.rejected, action)
}

func (a *Agent) noteRejected(action string) {
	a.autoState.mu.Lock()
	defer a.autoState.mu.Unlock()
	if a.autoState.rejected == nil {
		a.autoState.rejected = make(map[string]bool)
	}
	a.autoState.rejected[action] = true
}

func (a *Agent) noteBlocked(callID, binding string) {
	a.autoState.mu.Lock()
	defer a.autoState.mu.Unlock()
	a.autoState.inARow++
	if callID == "" {
		return
	}
	if a.autoState.blocked == nil {
		a.autoState.blocked = make(map[string]string)
	}
	a.autoState.blocked[callID] = binding
}

func (a *Agent) AllowBlocked(callID string) bool {
	a.autoState.mu.Lock()
	defer a.autoState.mu.Unlock()
	binding, ok := a.autoState.blocked[callID]
	if !ok {
		return false
	}
	delete(a.autoState.blocked, callID)
	if a.autoState.released == nil {
		a.autoState.released = make(map[string]bool)
	}
	a.autoState.released[binding] = true
	return true
}

func (a *Agent) takeReleased(binding string) bool {
	a.autoState.mu.Lock()
	defer a.autoState.mu.Unlock()
	released := a.autoState.released[binding]
	delete(a.autoState.released, binding)
	return released
}

func autoTaintNotice(source string) string {
	return "Session is now tainted by " + source + ": sandboxed work still runs, and the reviewer needs your explicit request for more actions"
}
