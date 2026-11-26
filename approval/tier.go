package approval

import (
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// MinimumTier derives the plan 2.7 floor Tier for card from its verified
// metadata alone, independent of card.Tier.
//
// Rules (plan 2.7):
//   - Tier 2: PROD target environment (after normalization), a suspicious
//     environment label (one that contains anything but printable ASCII, or
//     that normalization would change), destructive delete (effect or
//     change), stateful change, any taint provenance, or irreversible /
//     unknown reversibility on anything that is not Tier 0.
//   - Tier 0: verified read-only execution only. The card must carry caller
//     verified evidence (Confined or DryRun), at least one Effect, and only
//     read-class Effects (commands.read). Confined cards must have no
//     Changes; DryRun cards may list the Changes they preview, including
//     removals and stateful rows: a dry run changes nothing, so its
//     evidence wins over the rows it previews (the destructive and stateful
//     rules apply to the action, and a dry run's effects are read-class
//     only). Never PROD, tainted or irreversible.
//   - Tier 1: reversible or recoverable untainted mutations.
//
// Zero values of every field select the strict interpretation.
func MinimumTier(card EffectCard) Tier {
	if environmentRequiresTier2(card.Target.Environment) {
		return Tier2
	}
	if card.Tainted() {
		return Tier2
	}
	if isVerifiedReadOnly(card) {
		return Tier0
	}
	if hasDestructiveDelete(card) {
		return Tier2
	}
	if hasStatefulChange(card) {
		return Tier2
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

const (
	// minSalientVisible is the minimum number of visible (non-space)
	// characters a Tier 2 confirmation string must have.
	minSalientVisible = 3
	// maxSalientBytes bounds how much an operator is asked to re-type.
	maxSalientBytes = 64
)

// reservedConfirmations are tokens an operator might type out of habit at
// any prompt. A confirmation string equal to one of them (case-insensitive)
// would turn Tier 2 back into a single-word approval.
var reservedConfirmations = map[string]bool{
	"a": true, "y": true, "n": true, "q": true, "ok": true, "no": true,
	"yes": true, "yep": true, "yeah": true, "yup": true, "sure": true,
	"okay": true, "approve": true, "approved": true, "accept": true,
	"allow": true, "confirm": true, "confirmed": true, "continue": true,
	"proceed": true, "go": true, "run": true, "do": true, "true": true,
	"false": true, "reject": true, "deny": true, "cancel": true,
	"abort": true, "quit": true, "exit": true, "stop": true, "none": true,
	"null": true, "nil": true, "redacted": true,
}

// SalientTarget returns the string an operator must re-type to confirm a
// Tier 2 action, or "" when no acceptable string exists. An empty return
// means the request cannot be approved from an interactive prompt at all.
//
// Candidates, in order: card.SalientTarget (only when it equals one of the
// resource identifiers below, so it is always derived from the actual host
// or resource), destructive or stateful Change subjects, other Change
// subjects, Effect targets, then Target.Host. The tool/action name is never
// used. A candidate (after trimming surrounding spaces) is accepted only if:
//   - it is printable ASCII (no controls, escapes, invisible or format
//     characters, combining marks or non-ASCII confusables), with no '"' or
//     '\' and no run of two or more spaces, so it reads unambiguously;
//   - it has at least 3 visible characters and at most 64 bytes;
//   - secret masking leaves it unchanged (it contains no secret);
//   - it is not a reserved shortcut token (a, y, yes, n, no, approve, ...).
func SalientTarget(card EffectCard) string {
	var resources []string
	for _, ch := range card.Changes {
		if ch.Stateful || isDestructiveChangeAction(ch.Action) {
			resources = append(resources, ch.Subject)
		}
	}
	for _, ch := range card.Changes {
		if !ch.Stateful && !isDestructiveChangeAction(ch.Action) {
			resources = append(resources, ch.Subject)
		}
	}
	for _, eff := range card.Effects {
		resources = append(resources, eff.Target)
	}
	resources = append(resources, card.Target.Host)

	if preferred := strings.TrimSpace(card.SalientTarget); preferred != "" {
		for _, r := range resources {
			if strings.TrimSpace(r) == preferred {
				if acceptableSalient(preferred) {
					return preferred
				}
				break
			}
		}
	}
	for _, r := range resources {
		if s := strings.TrimSpace(r); acceptableSalient(s) {
			return s
		}
	}
	return ""
}

func acceptableSalient(s string) bool {
	if len(s) > maxSalientBytes {
		return false
	}
	visible := 0
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ':
			if prevSpace {
				return false
			}
			prevSpace = true
			continue
		case c < 0x21 || c > 0x7E, c == '"', c == '\\':
			return false
		}
		prevSpace = false
		visible++
	}
	if visible < minSalientVisible {
		return false
	}
	if reservedConfirmations[strings.ToLower(s)] {
		return false
	}
	return secrets.Mask(s) == s
}

// tier2Reasons explains in plain words why card requires Tier 2 confirmation.
func tier2Reasons(card EffectCard) []string {
	var reasons []string
	prod, suspicious := classifyEnvironment(card.Target.Environment)
	if prod {
		reasons = append(reasons, "PROD target")
	}
	if suspicious {
		reasons = append(reasons, "suspicious environment label")
	}
	if card.Tainted() {
		reasons = append(reasons, "tainted session")
	}
	if !isVerifiedReadOnly(card) {
		if hasDestructiveDelete(card) {
			reasons = append(reasons, "destructive delete")
		}
		if hasStatefulChange(card) {
			reasons = append(reasons, "stateful change")
		}
		switch card.Reversibility {
		case Reversible, Recoverable:
		case Irreversible:
			reasons = append(reasons, "irreversible action")
		default:
			reasons = append(reasons, "cannot be undone automatically")
		}
	}
	if len(reasons) == 0 && card.Tier >= Tier2 {
		reasons = append(reasons, "escalated by policy")
	}
	return reasons
}

// environmentRequiresTier2 reports whether env is a PROD label or a label
// that cannot be classified safely.
func environmentRequiresTier2(env string) bool {
	prod, suspicious := classifyEnvironment(env)
	return prod || suspicious
}

// classifyEnvironment normalizes env and reports whether it names a
// production environment and whether it is suspicious.
//
// An environment label is operator configuration, so anything other than
// printable ASCII with single interior spaces is suspicious: escapes,
// controls, zero-width / format characters and non-ASCII confusables could
// make "pr​od" or a fullwidth "ｐｒｏｄ" display like PROD while not
// matching it. The PROD check runs on the label with every non-ASCII and
// non-printable rune removed, so hidden characters cannot split the word.
func classifyEnvironment(env string) (prod, suspicious bool) {
	trimmed := strings.TrimSpace(env)
	if trimmed == "" {
		return false, false
	}
	var visible strings.Builder
	prevSpace := false
	for _, r := range trimmed {
		switch {
		case r == ' ':
			if prevSpace {
				suspicious = true
			}
			prevSpace = true
			visible.WriteRune(r)
			continue
		case r < 0x21 || r > 0x7E:
			suspicious = true
			prevSpace = false
			continue
		}
		prevSpace = false
		visible.WriteRune(r)
	}
	return isProdLabel(strings.ToLower(visible.String())), suspicious
}

// isProdLabel matches prod, production, prd and live as words (optionally
// followed by digits, as in prod2), and words ending in prod/production
// (euprod), except negations such as non-prod, nonprod, pre-prod, preprod
// and pre-production.
func isProdLabel(lower string) bool {
	tokens := strings.FieldsFunc(lower, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	for i, tok := range tokens {
		base := strings.TrimRight(tok, "0123456789")
		negated := i > 0 && (tokens[i-1] == "non" || tokens[i-1] == "pre")
		switch {
		case base == "prod" || base == "production" || base == "prd" || base == "live":
			if !negated {
				return true
			}
		case strings.HasSuffix(base, "prod") || strings.HasSuffix(base, "production"):
			if !negated && !strings.HasPrefix(base, "non") && !strings.HasPrefix(base, "pre") {
				return true
			}
		}
	}
	return false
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

// isVerifiedReadOnly reports whether card qualifies for Tier 0: verified
// confinement or dry-run evidence and only read-class effects.
func isVerifiedReadOnly(card EffectCard) bool {
	if !card.Confined && !card.DryRun {
		return false
	}
	if len(card.Effects) == 0 {
		return false
	}
	if len(card.Changes) > 0 && !card.DryRun {
		return false
	}
	switch card.Reversibility {
	case ReversibilityUnknown, Reversible, Recoverable:
	default:
		return false
	}
	for _, eff := range card.Effects {
		if eff.Setting != securitypolicy.SettingReadCommands {
			return false
		}
	}
	return true
}
