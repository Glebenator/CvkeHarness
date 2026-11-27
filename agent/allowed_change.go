// Silent runs of policy-allowed changes under approval.allowed_changes: run, and the floors that still ask.
package agent

import (
	"context"
	"errors"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/shell"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

const allowedChangeReason = "allowed by the policy (approval.allowed_changes: run), no approval"

func (a *Agent) allowedChange(name string, effects []sp.Effect, card approval.EffectCard) (bool, string) {
	if !a.opts.Authority.Policy().RunsAllowedChanges() {
		return false, ""
	}
	if floor := a.allowedChangeFloor(name, effects, card); floor != "" {
		return false, "the policy allows " + name + " and runs allowed changes without approval, but " + floor
	}
	return true, ""
}

func (a *Agent) allowedChangeFloor(name string, effects []sp.Effect, card approval.EffectCard) string {
	home := ""
	if a.opts.Protected != nil {
		home = a.opts.Protected.Home()
	}
	prod, suspicious := approval.ClassifyEnvironment(a.opts.Environment)
	floor := shell.AllowedChangeFloor(effects, home)
	switch {
	case floor == shell.FloorNotChange:
		return floor
	case name == tools.SystemCronManageName || floor == shell.FloorScheduled:
		return shell.FloorScheduled
	case len(a.taint.snapshot()) > 0 || card.Tainted():
		return "this session has read untrusted content"
	case (prod || suspicious) && card.Reversibility != approval.Reversible && card.Reversibility != approval.Recoverable:
		return "it cannot be undone automatically and the target is PROD"
	case floor != "" || approval.TouchesSystemPath(card):
		return shell.FloorSystemPath
	}
	return ""
}

func (a *Agent) allowedChangeLabel() string {
	policy := a.opts.Authority.Policy()
	if policy.OverrideCount() == 0 {
		return "ran without approval (" + policy.Summary() + " profile)"
	}
	return "ran without approval (" + policy.Summary() + ")"
}

func (a *Agent) auditAllowedChange(ctx context.Context, ev *ToolEvent, name, target string) error {
	ev.Unapproved = a.allowedChangeLabel()
	err := a.opts.Authority.Audit(context.WithoutCancel(ctx), authority.AuditEvent{
		Time: a.opts.Now(), Kind: authority.AuditToolUnapproved, ActionKind: name, Target: target,
		Decision: string(sp.DecisionAllow), Reason: allowedChangeReason,
	})
	if err != nil {
		ev.Unapproved = ""
		return errors.New("not run: running it without approval could not be recorded in the audit log")
	}
	return nil
}
