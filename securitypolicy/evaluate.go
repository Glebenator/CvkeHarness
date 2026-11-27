// Combines policy decisions for classified effects and explains the result.

package securitypolicy

import (
	"fmt"
	"strings"
)

type Verdict struct {
	Decision Decision
	Deciding []Effect
	Reasons  []string
}

func (p EffectivePolicy) Evaluate(effects []Effect) Verdict {
	if len(effects) == 0 {
		return Verdict{Decision: DecisionDeny, Reasons: []string{"no effects declared; unclassified actions are denied"}}
	}
	verdict := Verdict{Decision: DecisionAllow}
	for _, effect := range effects {
		decision, reason := p.decide(effect)
		switch {
		case decision.rank() > verdict.Decision.rank():
			verdict = Verdict{Decision: decision}
			fallthrough
		case decision == verdict.Decision:
			verdict.Deciding = append(verdict.Deciding, effect)
			verdict.Reasons = append(verdict.Reasons, reason)
		}
	}
	return verdict
}

func (p EffectivePolicy) decide(effect Effect) (Decision, string) {
	setting, ok := SettingByID(effect.Setting)
	switch {
	case !ok:
		return DecisionDeny, describe(effect, fmt.Sprintf("unknown policy setting %q; denied", effect.Setting))
	case setting.Kind != KindDecision:
		return DecisionDeny, describe(effect, fmt.Sprintf("%s is not a decision setting; denied", setting.ID))
	}
	decision := Decision(p.values[setting.ID])
	if !decision.Valid() {
		return DecisionDeny, describe(effect, fmt.Sprintf("%s has no valid policy value; denied", setting.ID))
	}
	source := "override"
	if p.origins[setting.ID] != OriginOverride {
		source = string(p.Profile) + " profile"
	}
	return decision, describe(effect, fmt.Sprintf("%s: %s (%s)", setting.Label, decision, source))
}

func describe(effect Effect, head string) string {
	var b strings.Builder
	b.WriteString(head)
	if effect.Detail != "" {
		fmt.Fprintf(&b, " — %q", effect.Detail)
	}
	if effect.Target != "" {
		fmt.Fprintf(&b, " [target %q]", effect.Target)
	}
	return b.String()
}
