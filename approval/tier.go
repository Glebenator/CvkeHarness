package approval

import (
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// MinimumTier derives the plan 2.7 floor Tier for card from its verified
// metadata alone, independent of card.Tier.
//
// Rules (plan 2.7):
//   - Tier 2: PROD target environment, destructive delete (effect or change),
//     stateful change, any taint provenance, or irreversible / unknown
//     reversibility on non-read actions.
//   - Tier 0: confined reads / dry-runs only (no Changes, at least one Effect,
//     all Effects are commands.read, not PROD, untainted, not irreversible).
//   - Tier 1: reversible or recoverable untainted mutations.
func MinimumTier(card EffectCard) Tier {
	if isProdEnvironment(card.Target.Environment) {
		return Tier2
	}
	if card.Tainted() {
		return Tier2
	}
	if hasDestructiveDelete(card) {
		return Tier2
	}
	if hasStatefulChange(card) {
		return Tier2
	}
	if isConfinedRead(card) {
		return Tier0
	}
	if card.Reversibility != Reversible && card.Reversibility != Recoverable {
		return Tier2
	}
	return Tier1
}

// EffectiveTier returns the confirmation Tier a Broker must enforce for card.
// Brokers may raise a request's tier to satisfy MinimumTier, never lower it.
func EffectiveTier(card EffectCard) Tier {
	floor := MinimumTier(card)
	proposed := card.Tier
	if proposed < Tier0 {
		proposed = Tier0
	}
	if proposed > Tier2 {
		proposed = Tier2
	}
	if proposed > floor {
		return proposed
	}
	return floor
}

// SalientTarget returns the single-line, secret-masked, terminal-sanitized
// target string an operator must re-type to confirm a Tier 2 action.
//
// If card.SalientTarget is empty (or empty after sanitization), it falls back
// deterministically to the first destructive/stateful Change subject, then any
// Change subject, then an Effect target, then Target.Host, then Action. An
// empty return means no safe confirmation token exists and the broker must
// refuse approval.
func SalientTarget(card EffectCard) string {
	if s := sanitizeSingleLine(card.SalientTarget); s != "" {
		return s
	}
	for _, ch := range card.Changes {
		if ch.Stateful || isDestructiveChangeAction(ch.Action) {
			if s := sanitizeSingleLine(ch.Subject); s != "" {
				return s
			}
		}
	}
	for _, ch := range card.Changes {
		if s := sanitizeSingleLine(ch.Subject); s != "" {
			return s
		}
	}
	for _, eff := range card.Effects {
		if s := sanitizeSingleLine(eff.Target); s != "" {
			return s
		}
	}
	if s := sanitizeSingleLine(card.Target.Host); s != "" {
		return s
	}
	if s := sanitizeSingleLine(card.Action); s != "" {
		return s
	}
	return ""
}

// tier2Reasons explains in plain words why card requires Tier 2 confirmation.
func tier2Reasons(card EffectCard) []string {
	var reasons []string
	if isProdEnvironment(card.Target.Environment) {
		reasons = append(reasons, "PROD target")
	}
	if card.Tainted() {
		reasons = append(reasons, "tainted session")
	}
	if hasDestructiveDelete(card) {
		reasons = append(reasons, "destructive delete")
	}
	if hasStatefulChange(card) {
		reasons = append(reasons, "stateful change")
	}
	if !isConfinedRead(card) {
		switch card.Reversibility {
		case Irreversible:
			reasons = append(reasons, "irreversible action")
		case ReversibilityUnknown:
			reasons = append(reasons, "unknown reversibility")
		default:
			if card.Reversibility != Reversible && card.Reversibility != Recoverable {
				reasons = append(reasons, "unknown reversibility")
			}
		}
	} else if card.Reversibility == Irreversible {
		reasons = append(reasons, "irreversible action")
	}
	if len(reasons) == 0 && card.Tier >= Tier2 {
		reasons = append(reasons, "escalated by policy")
	}
	return reasons
}

func isProdEnvironment(env string) bool {
	e := strings.ToLower(strings.TrimSpace(termui.SanitizeLine(env)))
	if e == "" {
		return false
	}
	if e == "prod" || e == "production" {
		return true
	}
	if strings.HasPrefix(e, "prod-") || strings.HasPrefix(e, "prod_") || strings.HasPrefix(e, "prod/") || strings.HasPrefix(e, "prod.") {
		return true
	}
	if strings.HasPrefix(e, "non") || strings.HasPrefix(e, "pre") {
		return false
	}
	return strings.HasSuffix(e, "-prod") || strings.HasSuffix(e, "_prod") || strings.HasSuffix(e, "/prod") || strings.HasSuffix(e, ".prod")
}

func hasDestructiveDelete(card EffectCard) bool {
	for _, eff := range card.Effects {
		switch eff.Setting {
		case securitypolicy.SettingFileDelete,
			securitypolicy.SettingDatabaseDestructive,
			securitypolicy.SettingRawDeviceAccess:
			return true
		}
	}
	for _, ch := range card.Changes {
		if isDestructiveChangeAction(ch.Action) {
			return true
		}
	}
	return false
}

func isDestructiveChangeAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "delete", "remove", "rm", "purge", "drop", "truncate", "wipe", "destroy", "format":
		return true
	default:
		return false
	}
}

func hasStatefulChange(card EffectCard) bool {
	for _, ch := range card.Changes {
		if ch.Stateful {
			return true
		}
	}
	return false
}

func isConfinedRead(card EffectCard) bool {
	if len(card.Changes) > 0 || len(card.Effects) == 0 {
		return false
	}
	if card.Reversibility == Irreversible {
		return false
	}
	if card.Reversibility != ReversibilityUnknown && card.Reversibility != Reversible && card.Reversibility != Recoverable {
		return false
	}
	for _, eff := range card.Effects {
		if eff.Setting != securitypolicy.SettingReadCommands {
			return false
		}
	}
	return true
}

// sanitizeText applies terminal sanitization and secret masking while
// preserving newlines/tabs for multiline fields (commands, diffs, advice).
func sanitizeText(s string) string {
	return termui.Sanitize(secrets.Mask(termui.Sanitize(s)))
}

// sanitizeSingleLine masks secrets (including multiline PEM blocks smuggled
// into a single-line field) and collapses the result into one terminal-safe line.
func sanitizeSingleLine(s string) string {
	return strings.TrimSpace(termui.SanitizeLine(secrets.Mask(termui.Sanitize(s))))
}
