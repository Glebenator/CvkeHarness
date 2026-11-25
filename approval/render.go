package approval

import (
	"fmt"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	ruleWidth = 72

	ansiReset       = "\x1b[0m"
	ansiBold        = "\x1b[1m"
	ansiDim         = "\x1b[2m"
	ansiCyanBold    = "\x1b[1;36m"
	ansiYellowBold  = "\x1b[1;33m"
	ansiRedBold     = "\x1b[1;31m"
	ansiTier2Banner = "\x1b[1;97;41m"
)

// FormatOptions controls how FormatCard renders an Effect Card.
type FormatOptions struct {
	// Color enables ANSI styling for interactive terminals. Leave false for
	// non-TTY writers, NO_COLOR, and plain-text logs.
	Color bool
	// Now is the reference time used to format relative Request.ExpiresAt
	// durations. When zero, time.Now() is used.
	Now time.Time
}

// FormatCard renders req's Effect Card as readable terminal text (excluding
// the interactive prompt line). Every untrusted string from req and req.Card
// passes through secret masking and terminal sanitization before display.
func FormatCard(req Request, opts FormatOptions) string {
	tier := EffectiveTier(req.Card)
	style := cardStyler{color: opts.Color}

	var b strings.Builder

	if tier == Tier2 {
		rule := strings.Repeat("=", ruleWidth)
		b.WriteString(style.redBold(rule))
		b.WriteByte('\n')
		b.WriteString(style.tier2Banner("!! HIGH-RISK APPROVAL REQUIRED  [Tier 2 · Re-type target to confirm] !!"))
		b.WriteByte('\n')
		b.WriteString(style.redBold(rule))
		b.WriteByte('\n')
	} else {
		rule := strings.Repeat("-", ruleWidth)
		b.WriteString(style.dim(rule))
		b.WriteByte('\n')
		b.WriteString(style.cyanBold("APPROVAL REQUIRED  [Tier 1 · Single-use]"))
		b.WriteByte('\n')
		b.WriteString(style.dim(rule))
		b.WriteByte('\n')
	}

	if req.Card.Tainted() {
		b.WriteString(style.yellowBold(formatTaintLine(req.Card.Taint)))
		b.WriteByte('\n')
	}

	writeKV(&b, style, "Target:", formatTarget(req.Card.Target, style))
	writeKV(&b, style, "Reversibility:", formatReversibility(req.Card.Reversibility, style))

	if tier == Tier2 {
		if reasons := tier2Reasons(req.Card); len(reasons) > 0 {
			writeKV(&b, style, "Why Tier 2:", style.redBold(strings.Join(reasons, ", ")))
		}
	}

	if actionLine := formatActionSummary(req.Card); actionLine != "" {
		writeKV(&b, style, "Action:", actionLine)
	}

	if reason := sanitizeSingleLine(req.Reason); reason != "" {
		writeKV(&b, style, "Reason:", reason)
	}

	if cmd := strings.TrimRight(sanitizeText(req.Card.Command), "\n"); strings.TrimSpace(cmd) != "" {
		b.WriteByte('\n')
		b.WriteString(style.bold("Command:"))
		b.WriteByte('\n')
		writeIndentedBlock(&b, cmd, "  ")
	}

	if len(req.Card.Changes) > 0 {
		b.WriteByte('\n')
		b.WriteString(style.bold("Changes:"))
		b.WriteByte('\n')
		for _, ch := range req.Card.Changes {
			writeChange(&b, ch, style)
		}
	}

	if len(req.Card.Effects) > 0 {
		b.WriteByte('\n')
		b.WriteString(style.bold("Effects:"))
		b.WriteByte('\n')
		for _, eff := range req.Card.Effects {
			writeEffect(&b, eff)
		}
	}

	if advice := strings.TrimRight(sanitizeText(req.Advice), "\n"); strings.TrimSpace(advice) != "" {
		b.WriteByte('\n')
		b.WriteString(style.dim("Advisor note (untrusted):"))
		b.WriteByte('\n')
		writeIndentedBlock(&b, advice, "  ")
	}

	b.WriteByte('\n')
	writeKV(&b, style, "Scope:", formatScope(req, opts.Now))

	if tier == Tier2 {
		b.WriteString(style.redBold(strings.Repeat("=", ruleWidth)))
		b.WriteByte('\n')
	} else {
		b.WriteString(style.dim(strings.Repeat("-", ruleWidth)))
		b.WriteByte('\n')
	}

	return b.String()
}

func writeKV(b *strings.Builder, style cardStyler, label, value string) {
	padded := fmt.Sprintf("%-14s ", label)
	b.WriteString(style.bold(padded))
	b.WriteString(value)
	b.WriteByte('\n')
}

func writeIndentedBlock(b *strings.Builder, text, indent string) {
	for _, line := range strings.Split(text, "\n") {
		b.WriteString(indent)
		b.WriteString(line)
		b.WriteByte('\n')
	}
}

func formatTaintLine(sources []TaintSource) string {
	labels := make([]string, 0, len(sources))
	for _, src := range sources {
		label := sanitizeSingleLine(src.Label)
		if label == "" {
			label = "untrusted input"
		}
		labels = append(labels, label)
	}
	return "[TAINTED BY: " + strings.Join(labels, ", ") + "]"
}

func formatTarget(t Target, style cardStyler) string {
	host := sanitizeSingleLine(t.Host)
	if host == "" {
		host = "unknown host"
	}
	env := sanitizeSingleLine(t.Environment)
	var envPart string
	if env != "" {
		if isProdEnvironment(env) {
			envPart = style.redBold(strings.ToUpper(env))
		} else {
			envPart = env
		}
	} else {
		envPart = "unknown env"
	}

	verified := "unverified"
	if t.Verified {
		verified = "verified"
	}
	return fmt.Sprintf("%s · %s (%s)", host, envPart, verified)
}

func formatReversibility(r Reversibility, style cardStyler) string {
	switch r {
	case Reversible:
		return "Reversible (can be undone directly)"
	case Recoverable:
		return "Recoverable (snapshotted / journaled for rollback)"
	case Irreversible:
		return style.redBold("Irreversible (cannot be undone)")
	default:
		return style.redBold("Unknown (treated as irreversible)")
	}
}

func formatActionSummary(card EffectCard) string {
	action := sanitizeSingleLine(card.Action)
	summary := sanitizeSingleLine(card.Summary)
	switch {
	case action != "" && summary != "":
		return action + " — " + summary
	case action != "":
		return action
	default:
		return summary
	}
}

func writeChange(b *strings.Builder, ch Change, style cardStyler) {
	kind := sanitizeSingleLine(string(ch.Kind))
	action := sanitizeSingleLine(ch.Action)
	subject := sanitizeSingleLine(ch.Subject)

	b.WriteString("  - ")
	if kind != "" {
		b.WriteByte('[')
		b.WriteString(kind)
		b.WriteString("] ")
	}
	switch {
	case action != "" && subject != "":
		b.WriteString(action)
		b.WriteByte(' ')
		b.WriteString(subject)
	case action != "":
		b.WriteString(action)
	case subject != "":
		b.WriteString(subject)
	default:
		b.WriteString("change")
	}
	if ch.Stateful {
		b.WriteByte(' ')
		b.WriteString(style.redBold("(STATEFUL)"))
	}
	b.WriteByte('\n')

	before := sanitizeSingleLine(ch.Before)
	after := sanitizeSingleLine(ch.After)
	switch {
	case before != "" && after != "":
		b.WriteString("    ")
		b.WriteString(before)
		b.WriteString(" -> ")
		b.WriteString(after)
		b.WriteByte('\n')
	case before != "":
		b.WriteString("    before: ")
		b.WriteString(before)
		b.WriteByte('\n')
	case after != "":
		b.WriteString("    after: ")
		b.WriteString(after)
		b.WriteByte('\n')
	}

	if diff := strings.TrimRight(sanitizeText(ch.Diff), "\n"); strings.TrimSpace(diff) != "" {
		b.WriteString("    diff:\n")
		writeIndentedBlock(b, diff, "      ")
	}
}

func writeEffect(b *strings.Builder, eff securitypolicy.Effect) {
	setting := sanitizeSingleLine(eff.Setting)
	detail := sanitizeSingleLine(eff.Detail)
	target := sanitizeSingleLine(eff.Target)

	b.WriteString("  - ")
	if setting != "" {
		b.WriteString(setting)
	} else {
		b.WriteString("unknown.effect")
	}
	if detail != "" {
		b.WriteString(": ")
		b.WriteString(detail)
	}
	if target != "" {
		b.WriteString(" (")
		b.WriteString(target)
		b.WriteByte(')')
	}
	b.WriteByte('\n')
}

func formatScope(req Request, now time.Time) string {
	parts := []string{"Single-use exact match"}
	if digest := sanitizeSingleLine(req.GrantDigest); digest != "" {
		if len(digest) > 32 {
			digest = digest[:16] + "..."
		}
		parts = append(parts, "grant "+digest)
	}
	if !req.ExpiresAt.IsZero() {
		if now.IsZero() {
			now = time.Now()
		}
		d := req.ExpiresAt.Sub(now).Round(time.Second)
		if d <= 0 {
			parts = append(parts, "expired")
		} else {
			parts = append(parts, "expires in "+formatDuration(d))
		}
	}
	return strings.Join(parts, " · ")
}

func formatDuration(d time.Duration) string {
	if d%time.Minute == 0 && d >= time.Minute {
		if d%time.Hour == 0 {
			return fmt.Sprintf("%dh", int(d/time.Hour))
		}
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}

type cardStyler struct {
	color bool
}

func (s cardStyler) wrap(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return code + text + ansiReset
}

func (s cardStyler) bold(text string) string        { return s.wrap(ansiBold, text) }
func (s cardStyler) dim(text string) string         { return s.wrap(ansiDim, text) }
func (s cardStyler) cyanBold(text string) string    { return s.wrap(ansiCyanBold, text) }
func (s cardStyler) yellowBold(text string) string  { return s.wrap(ansiYellowBold, text) }
func (s cardStyler) redBold(text string) string     { return s.wrap(ansiRedBold, text) }
func (s cardStyler) tier2Banner(text string) string { return s.wrap(ansiTier2Banner, text) }
