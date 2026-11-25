package securitypolicy

import (
	"fmt"
	"strings"
)

// Verdict is the lattice outcome of evaluating a set of effects.
type Verdict struct {
	// Decision is the strictest decision over all effects (deny > ask > allow).
	Decision Decision
	// Deciding are the effects whose own decision equals Decision, in input
	// order. They are what an Effect Card should highlight.
	Deciding []Effect
	// Reasons has one explanation per Deciding entry, in the same order.
	Reasons []string
}

// Evaluate maps every effect to its decision under p and returns the
// strictest. It fails closed: an empty effect list, an unknown setting ID, a
// setting that is not a decision setting, or a missing/invalid policy value
// (for example a zero EffectivePolicy) each evaluate to deny.
//
// Evaluate is the only place effects become decisions. Nothing advisory (the
// llm_advisor profile, model advice, memory) is an input, so advice can never
// turn an ask or deny into an allow.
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
		b.WriteString(" — ")
		b.WriteString(effect.Detail)
	}
	if effect.Target != "" {
		fmt.Fprintf(&b, " [target %q]", effect.Target)
	}
	return b.String()
}
