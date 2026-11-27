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
	// Width is the terminal width in columns. Every physical line of the
	// card fits in it, so the terminal never wraps a line and untrusted text
	// can never start at column one. Zero means 80; values below 32 are
	// raised to 32.
	Width int
}

// FormatCard renders req's Effect Card as readable terminal text (excluding
// the interactive prompt line). Every untrusted string from req and req.Card
// is secret-masked, terminal-sanitized, stripped of hidden characters
// (shown as <U+XXXX>), capped with an explicit "… (N more characters)"
// marker, and hard-wrapped below an indent or gutter.
func FormatCard(req Request, opts FormatOptions) string {
	tier := EffectiveTier(req.Card)
	style := cardStyler{color: opts.Color}
	w := newCardWriter(opts.Width)
	ruleLen := min(ruleWidth, w.width)

	if tier == Tier2 {
		rule := strings.Repeat("=", ruleLen)
		w.line("", "", style.redBold(rule))
		w.line("", "   ", style.tier2Banner("!! HIGH-RISK APPROVAL REQUIRED  [Tier 2 · Re-type target to confirm] !!"))
		w.line("", "", style.redBold(rule))
	} else {
		rule := strings.Repeat("-", ruleLen)
		w.line("", "", style.dim(rule))
		if tier == Tier0 {
			w.line("", "  ", style.cyanBold("READ-ONLY PREVIEW  [Tier 0]"))
		} else {
			w.line("", "  ", style.cyanBold("APPROVAL REQUIRED  [Tier 1 · Single-use]"))
		}
		w.line("", "", style.dim(rule))
	}

	if req.Card.Tainted() {
		w.line("", "  ", style.yellowBold(formatTaintLine(req.Card.Taint)))
	}

	writeKV(w, style, "Target:", formatTarget(req.Card.Target, style))
	writeKV(w, style, "Reversibility:", formatReversibility(req.Card, style))
	if undo := displayLine(req.Card.Undo); undo != "" {
		writeKV(w, style, "Undo:", undo)
	}

	if tier == Tier2 {
		if reasons := Tier2Reasons(req.Card); len(reasons) > 0 {
			writeKV(w, style, "Why Tier 2:", style.redBold(strings.Join(reasons, ", ")))
		}
	}
	// Every Tier 2 card, and any card whose action touches more than one
	// target, lists them all up front, highest risk first.
	if tier == Tier2 || len(Targets(req.Card)) > 1 {
		if targets := formatTargets(req.Card, tier == Tier2); targets != "" {
			writeKV(w, style, "Targets:", targets)
		}
	}

	if actionLine := formatActionSummary(req.Card); actionLine != "" {
		writeKV(w, style, "Action:", actionLine)
	}

	if digest := displayLine(req.Card.PlanDigest); digest != "" {
		writeKV(w, style, "Plan SHA-256:", digest)
	}
	if reason := displayLine(req.Reason); reason != "" {
		writeKV(w, style, "Reason:", reason)
	}

	// The command comes before the changes unless it is long: then the
	// changes, what the operator is really approving, come first so a
	// long argv does not push them out of view.
	cmd := displayBlock(req.Card.Command, maxCommandField)
	command := func() {
		if cmd != "" {
			w.blank()
			w.line("", "", style.bold("Command:"))
			w.block("  ", cmd)
		}
	}
	longCommand := cmd != "" && len(req.Card.Changes) > 0 && commandLines(w.width, cmd) > maxLeadingCommandLines
	if !longCommand {
		command()
	}

	// A path is printed once: a later Change or Effect naming the same
	// path refers back to where it was shown.
	refs := pathRefs{}
	if len(req.Card.Changes) > 0 {
		w.blank()
		w.line("", "", style.bold("Changes:"))
		for i, ch := range req.Card.Changes {
			writeChange(w, i+1, ch, style)
			refs.note(ch.Subject, fmt.Sprintf("change %d", i+1))
		}
	}
	if longCommand {
		command()
	}

	if len(req.Card.Effects) > 0 {
		w.blank()
		w.line("", "", style.bold("Effects:"))
		for i, eff := range req.Card.Effects {
			writeEffect(w, i+1, eff, refs)
			refs.note(eff.Target, fmt.Sprintf("effect %d", i+1))
		}
	}

	if advice := displayBlock(req.Advice, maxAdviceField); advice != "" {
		w.blank()
		w.line("", "", style.dim("Advisor note (untrusted):"))
		w.block("  ", advice)
	}

	w.blank()
	if tier == Tier0 {
		writeKV(w, style, "Scope:", "No approval required.")
	} else {
		writeKV(w, style, "Scope:", formatScope(req, opts.Now))
	}
	if digest := strings.TrimSpace(req.GrantDigest); digest != "" {
		writeKV(w, style, "Binds action:", formatDigest(digest))
	}

	if tier == Tier2 {
		w.line("", "", style.redBold(strings.Repeat("=", ruleLen)))
	} else {
		w.line("", "", style.dim(strings.Repeat("-", ruleLen)))
	}

	return w.b.String()
}

// maxLeadingCommandLines is the most physical lines a command may take and
// still be shown above the changes.
const maxLeadingCommandLines = 1

// commandLines is how many physical lines cmd takes in the Command block.
func commandLines(width int, cmd string) int {
	scratch := newCardWriter(width)
	scratch.block("  ", cmd)
	return strings.Count(scratch.b.String(), "\n")
}

// displayBlock is CleanText with trailing newlines removed and the result
// capped to max runes; it returns "" for blank text.
func displayBlock(s string, max int) string {
	text := strings.TrimRight(CleanText(s), "\n")
	if strings.TrimSpace(text) == "" {
		return ""
	}
	return CapRunes(text, max)
}

const kvLabelWidth = 15

func writeKV(w *cardWriter, style cardStyler, label, value string) {
	padded := fmt.Sprintf("%-*s", kvLabelWidth, label)
	w.line(style.bold(padded), strings.Repeat(" ", kvLabelWidth), value)
}

func formatTaintLine(sources []TaintSource) string {
	labels := make([]string, 0, len(sources))
	for _, src := range sources {
		label := displayIdent(src.Label)
		if label == "" {
			label = "untrusted input"
		}
		labels = append(labels, label)
	}
	return "[TAINTED BY: " + strings.Join(labels, ", ") + "]"
}

func formatTarget(t Target, style cardStyler) string {
	if t.Local {
		return LocalTargetText(t)
	}
	host := displayIdent(t.Host)
	if host == "" {
		host = "unknown host"
	}
	env := displayIdent(t.Environment)
	var envPart string
	if env != "" {
		prod, suspicious := ClassifyEnvironment(t.Environment)
		switch {
		case prod:
			envPart = style.redBold(strings.ToUpper(env))
		case suspicious:
			envPart = style.redBold(env)
		default:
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

// LocalTargetText is the target line of a local operator action.
func LocalTargetText(t Target) string {
	host := displayIdent(t.Host)
	if host == "" {
		host = "localhost"
	}
	return "this machine (" + host + ") · local operator action"
}

func formatReversibility(card EffectCard, style cardStyler) string {
	description := ReversibilityText(card)
	if r := card.Reversibility; r == Reversible || r == Recoverable {
		return description
	}
	return style.redBold(description)
}

// maxReversibilityNote caps a tool's reversibility qualifier, in runes.
const maxReversibilityNote = 120

// ReversibilityText is the card's reversibility line: the level and, when
// the tool supplied EffectCard.ReversibilityNote, that qualifier in place
// of the level's generic description ("Reversible (Restart — the previous
// process state is not restored)"). The note is sanitised and capped.
func ReversibilityText(card EffectCard) string {
	note := displayLine(card.ReversibilityNote)
	if strings.TrimSpace(note) == "" {
		return ReversibilityDescription(card.Reversibility)
	}
	level := map[Reversibility]string{Reversible: "Reversible", Recoverable: "Recoverable", Irreversible: "Irreversible"}[card.Reversibility]
	if level == "" {
		level = ReversibilityDescription(card.Reversibility)
	}
	return level + " (" + CapRunes(note, maxReversibilityNote) + ")"
}

// ReversibilityDescription describes the undo guarantees in plain text.
func ReversibilityDescription(r Reversibility) string {
	switch r {
	case Reversible:
		return "Reversible (can be undone directly)"
	case Recoverable:
		return "Recoverable (snapshotted / journaled for rollback)"
	case Irreversible:
		return "Irreversible (cannot be undone)"
	default:
		return "Cannot be undone automatically"
	}
}

// maxListedTargets bounds the Tier 2 "Targets:" row; the rest are counted.
const maxListedTargets = 8

// formatTargets lists every distinct target the action mutates or
// contacts, highest risk first, marking the one the operator re-types.
func formatTargets(card EffectCard, retype bool) string {
	targets := Targets(card)
	if len(targets) == 0 {
		return ""
	}
	salient := ""
	if retype {
		salient = SalientTarget(card)
	}
	parts := make([]string, 0, min(len(targets), maxListedTargets)+1)
	for i, t := range targets {
		if i == maxListedTargets {
			parts = append(parts, fmt.Sprintf("and %d more", len(targets)-i))
			break
		}
		shown := displayLine(t)
		if t == salient {
			if t == card.Operation.label() {
				shown += " (re-type to approve this operation and " + operationPaths(card) + ")"
			} else {
				shown += " (re-type)"
			}
		}
		parts = append(parts, shown)
	}
	return strings.Join(parts, ", ")
}

// pathRefs remembers where each path-like subject or target (one holding a
// "/") was first printed, so it is shown once and referenced after.
type pathRefs map[string]string

func (r pathRefs) note(value, where string) {
	if key := strings.TrimSpace(value); strings.Contains(key, "/") {
		if _, seen := r[key]; !seen {
			r[key] = where
		}
	}
}

func (r pathRefs) ref(value string) string { return r[strings.TrimSpace(value)] }

// itemPrefix numbers a Changes or Effects row and returns the matching
// continuation indent.
func itemPrefix(n int) (string, string) {
	first := fmt.Sprintf("  %d. ", n)
	return first, strings.Repeat(" ", len(first))
}

func formatActionSummary(card EffectCard) string {
	action := displayLine(card.Action)
	summary := displayLine(card.Summary)
	switch {
	case action != "" && summary != "":
		return action + " — " + summary
	case action != "":
		return action
	default:
		return summary
	}
}

func writeChange(w *cardWriter, n int, ch Change, style cardStyler) {
	kind := displayLine(string(ch.Kind))
	action := displayLine(ch.Action)
	subject := displayLine(ch.Subject)
	if via := displayLine(ch.Via); via != "" && subject != "" {
		subject = via + " -> " + subject
	}

	var head strings.Builder
	if kind != "" {
		head.WriteByte('[')
		head.WriteString(kind)
		head.WriteString("] ")
	}
	switch {
	case action != "" && subject != "":
		head.WriteString(action)
		head.WriteByte(' ')
		head.WriteString(subject)
	case action != "":
		head.WriteString(action)
	case subject != "":
		head.WriteString(subject)
	default:
		head.WriteString("change")
	}
	if ch.Stateful {
		head.WriteByte(' ')
		head.WriteString(style.redBold("(STATEFUL)"))
	}
	first, indent := itemPrefix(n)
	w.line(first, indent, head.String())

	before := displayLine(ch.Before)
	after := displayLine(ch.After)
	switch {
	case before != "" && after != "":
		w.line(indent, indent+"  ", before+" -> "+after)
	case before != "":
		w.line(indent, indent+"  ", "before: "+before)
	case after != "":
		w.line(indent, indent+"  ", "after: "+after)
	}

	if diff := displayBlock(ch.Diff, maxDiffField); diff != "" {
		w.line(indent, indent+"  ", "diff:")
		w.block(indent+"  ", diff)
	}
}

func writeEffect(w *cardWriter, n int, eff securitypolicy.Effect, refs pathRefs) {
	setting := displayLine(eff.Setting)
	detail := displayLine(eff.Detail)
	target := displayLine(eff.Target)

	var b strings.Builder
	if setting != "" {
		b.WriteString(setting)
	} else {
		b.WriteString("unknown.effect")
	}
	if detail != "" {
		b.WriteString(": ")
		b.WriteString(detail)
	}
	switch where := refs.ref(eff.Target); {
	case target != "" && where != "":
		b.WriteString(" (see " + where + ")")
	case target != "":
		b.WriteString(" (")
		b.WriteString(target)
		b.WriteByte(')')
	}
	first, indent := itemPrefix(n)
	w.line(first, indent, b.String())
}

// formatScope describes the pending request. No grant exists until the
// operator approves, so the card states the response window (and, on its
// own row, the digest of the exact action an approval would bind), never a
// grant expiry.
func formatScope(req Request, now time.Time) string {
	head := "Single-use approval."
	if !req.ExpiresAt.IsZero() {
		if now.IsZero() {
			now = time.Now()
		}
		d := req.ExpiresAt.Sub(now).Round(time.Second)
		if d <= 0 {
			head += " This request has expired."
		} else {
			head += " Respond within " + formatDuration(d) + "."
		}
	}
	return head
}

// formatDigest shortens a hex grant digest longer than 32 digits to its first
// 12 digits (enough to tell grants apart on screen; the full digest is bound
// to the approval, not typed). A digest
// that is not plain hex is flagged and shown as a short escaped prefix, cut
// on rune boundaries.
func formatDigest(digest string) string {
	if isHex(digest) {
		if len(digest) > 32 {
			return digest[:12] + "..."
		}
		return digest
	}
	return "(not hex) " + CapRunes(displayIdent(digest), 16)
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return s != ""
}

func formatDuration(d time.Duration) string {
	plural := func(n int, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		return plural(int(d/time.Hour), "hour")
	case d >= time.Minute && d%time.Minute == 0:
		return plural(int(d/time.Minute), "minute")
	case d < time.Minute && d%time.Second == 0:
		return plural(int(d/time.Second), "second")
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
