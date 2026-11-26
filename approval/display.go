package approval

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

const (
	// defaultWidth is the terminal width assumed when none is known.
	defaultWidth = 80
	// minWidth is the narrowest layout FormatCard produces.
	minWidth = 32

	// Per-field caps, in runes after sanitization and masking.
	maxLineField    = 240
	maxCommandField = 4000
	maxDiffField    = 4000
	maxAdviceField  = 1000

	tabSpaces = "    "
)

// CleanLine turns an untrusted single-line field into its display form:
// mask -> sanitize -> mask -> collapse to one line -> mask -> reveal hidden
// characters -> mask. Masking runs on the raw value (secrets containing
// escape sequences), after sanitization (secrets split by escapes) and on
// the final single-line form (assignments joined by newline collapsing,
// such as "password\n=value").
func CleanLine(s string) string {
	m := secrets.Mask(s)
	m = secrets.Mask(termui.Sanitize(m))
	m = secrets.Mask(strings.TrimSpace(termui.SanitizeLine(m)))
	return secrets.Mask(revealHidden(m))
}

// CleanText is CleanLine for multiline fields (commands, diffs, advice):
// newlines survive, tabs become spaces so display width stays predictable.
func CleanText(s string) string {
	m := secrets.Mask(s)
	m = secrets.Mask(termui.Sanitize(m))
	m = strings.ReplaceAll(m, "\t", tabSpaces)
	return secrets.Mask(revealHidden(m))
}

// displayLine is CleanLine capped to maxLineField runes.
func displayLine(s string) string { return CapRunes(CleanLine(s), maxLineField) }

// displayIdent renders an identifier (host, environment, provenance label)
// with every non-ASCII rune escaped so confusables cannot pass as ASCII.
func displayIdent(s string) string { return CapRunes(CleanIdent(s), maxLineField) }

// CleanIdent sanitizes a single-line identifier and shows every non-ASCII
// rune as a code point so visually similar characters stay distinguishable.
func CleanIdent(s string) string { return escapeNonASCII(CleanLine(s)) }

// CapRunes truncates s to max runes and appends an explicit marker.
func CapRunes(s string, limit int) string {
	max := max(0, limit)
	n := utf8.RuneCountInString(s)
	if n <= max {
		return s
	}
	cut := 0
	for i := range s {
		if max == 0 {
			cut = i
			break
		}
		max--
	}
	kept := utf8.RuneCountInString(s[:cut])
	return s[:cut] + "… (" + strconv.Itoa(n-kept) + " more characters)"
}

func hiddenMarker(r rune) string { return fmt.Sprintf("<U+%04X>", r) }

// revealHidden replaces characters that render as nothing, as blank space
// indistinguishable from ASCII space, or on top of the previous column
// (format characters, variation selectors, fillers, non-ASCII spaces,
// line/paragraph separators, combining marks with no base or stacked more
// than two deep) with a visible <U+XXXX> marker.
func revealHidden(s string) string {
	var b strings.Builder
	changed := false
	marks := -1 // combining marks on the current base; -1: no base
	for i, r := range s {
		hidden := false
		switch {
		case r == utf8.RuneError || r < utf8.RuneSelf:
			marks = -1
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				marks = 0
			}
		case isInvisible(r):
			hidden = true
		case unicode.In(r, unicode.Mn, unicode.Me):
			if marks < 0 || marks >= 2 {
				hidden = true
			} else {
				marks++
			}
		default:
			marks = -1
			if unicode.IsLetter(r) || unicode.IsNumber(r) {
				marks = 0
			}
		}
		if hidden && !changed {
			b.Grow(len(s) + 16)
			b.WriteString(s[:i])
			changed = true
		}
		switch {
		case hidden:
			b.WriteString(hiddenMarker(r))
		case changed:
			b.WriteRune(r)
		}
	}
	if !changed {
		return s
	}
	return b.String()
}

func isInvisible(r rune) bool {
	switch {
	case unicode.Is(unicode.Cf, r):
		return true
	case r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF, r >= 0x180B && r <= 0x180F:
		return true // variation selectors
	case r == 0x034F, r == 0x115F, r == 0x1160, r == 0x3164, r == 0xFFA0, r == 0x2800:
		return true // grapheme joiner, Hangul fillers, braille blank
	case r == 0x2028 || r == 0x2029:
		return true
	case unicode.Is(unicode.Zs, r) && r != ' ':
		return true
	}
	return false
}

// escapeNonASCII replaces every non-ASCII rune with a <U+XXXX> marker.
func escapeNonASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			var b strings.Builder
			b.WriteString(s[:i])
			for _, r := range s[i:] {
				if r < utf8.RuneSelf {
					b.WriteRune(r)
				} else {
					b.WriteString(hiddenMarker(r))
				}
			}
			return b.String()
		}
	}
	return s
}

// runeWidth is an upper bound of the terminal columns r uses, following
// wcwidth with East Asian Ambiguous characters as narrow (the default
// outside CJK locales). East Asian Wide/Fullwidth ranges, emoji and symbol
// blocks, and the private use area count as two columns; generous ranges
// are used because overestimating only makes a line wrap earlier, it can
// never let one overflow. Zero-width and combining runes count as one.
func runeWidth(r rune) int {
	switch {
	case r < 0x20 || r == 0x7F:
		return 0
	case r < 0x1100:
		return 1
	case r <= 0x115F,
		r >= 0x2300 && r <= 0x23FF,
		r >= 0x2600 && r <= 0x27BF,
		r >= 0x2B00 && r <= 0x2BFF,
		r >= 0x2E80 && r <= 0xA4CF,
		r >= 0xA960 && r <= 0xA97F,
		r >= 0xAC00 && r <= 0xD7A3,
		r >= 0xE000 && r <= 0xFAFF,
		r >= 0xFE10 && r <= 0xFE19,
		r >= 0xFE30 && r <= 0xFE6F,
		r >= 0xFF00 && r <= 0xFF60,
		r >= 0xFFE0 && r <= 0xFFE6,
		r >= 0x16FE0 && r <= 0x1B2FF,
		r >= 0x1F000 && r <= 0x1FAFF,
		r >= 0x20000 && r <= 0x3FFFD,
		r >= 0xF0000:
		return 2
	}
	return 1
}

// displayWidth is the conservative width of s, ignoring the renderer's own
// SGR sequences (ESC [ ... m). Untrusted text never contains ESC here.
func displayWidth(s string) int {
	w := 0
	for i := 0; i < len(s); {
		if n := sgrLen(s[i:]); n > 0 {
			i += n
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		w += runeWidth(r)
		i += size
	}
	return w
}

// sgrLen returns the length of an SGR sequence at the start of s, or 0.
func sgrLen(s string) int {
	if len(s) < 3 || s[0] != 0x1B || s[1] != '[' {
		return 0
	}
	for j := 2; j < len(s); j++ {
		c := s[j]
		if c == 'm' {
			return j + 1
		}
		if (c < '0' || c > '9') && c != ';' {
			return 0
		}
	}
	return 0
}

// cardWriter builds an Effect Card whose physical lines never exceed width,
// so the terminal never wraps them: every continuation line starts with a
// gutter and no untrusted text can begin at column one.
type cardWriter struct {
	b     strings.Builder
	width int
}

func newCardWriter(width int) *cardWriter {
	if width <= 0 {
		width = defaultWidth
	}
	if width < minWidth {
		width = minWidth
	}
	return &cardWriter{width: width}
}

func (w *cardWriter) blank() { w.b.WriteByte('\n') }

// block writes multiline text with every logical line prefixed by indent and
// every wrapped continuation prefixed by indent + "↳ ".
func (w *cardWriter) block(indent, text string) {
	for _, l := range strings.Split(text, "\n") {
		w.line(indent, indent+"↳ ", l)
	}
}

type unit struct {
	s     string
	w     int
	sgr   bool
	space bool
}

// line writes text (sanitized, single line, possibly carrying the
// renderer's SGR codes) hard-wrapped to the width: first prefixes the first
// physical line and cont every continuation. Wrapping prefers the last
// space when that keeps at least half the line, otherwise it cuts at a rune
// boundary. Active styling is closed before each break and reopened after
// the continuation prefix so the gutter is never styled.
func (w *cardWriter) line(first, cont, text string) {
	availFirst := w.width - displayWidth(first)
	availCont := w.width - displayWidth(cont)

	var units []unit
	for i := 0; i < len(text); {
		if n := sgrLen(text[i:]); n > 0 {
			units = append(units, unit{s: text[i : i+n], sgr: true})
			i += n
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		units = append(units, unit{s: text[i : i+size], w: runeWidth(r), space: r == ' '})
		i += size
	}

	var lines [][]unit
	var cur []unit
	curW, avail := 0, availFirst
	lastSpace := -1
	for _, u := range units {
		if u.sgr {
			cur = append(cur, u)
			continue
		}
		if curW+u.w > avail && curW > 0 {
			if !u.space && lastSpace > 0 && widthOf(cur[:lastSpace]) >= avail/2 {
				lines = append(lines, cur[:lastSpace])
				cur = append([]unit(nil), cur[lastSpace+1:]...)
			} else {
				lines = append(lines, cur)
				cur = nil
			}
			curW, avail = widthOf(cur), availCont
			lastSpace = -1
			for k, c := range cur {
				if c.space {
					lastSpace = k
				}
			}
			if u.space && curW == 0 {
				continue
			}
		}
		cur = append(cur, u)
		curW += u.w
		if u.space {
			lastSpace = len(cur) - 1
		}
	}
	lines = append(lines, cur)

	active := ""
	for k, l := range lines {
		if k == 0 {
			w.b.WriteString(first)
		} else {
			w.b.WriteString(cont)
		}
		if active != "" {
			w.b.WriteString(active)
		}
		for _, u := range l {
			if u.sgr {
				if u.s == ansiReset {
					active = ""
				} else {
					active = u.s
				}
			}
			w.b.WriteString(u.s)
		}
		if active != "" {
			w.b.WriteString(ansiReset)
		}
		w.b.WriteByte('\n')
	}
}

func widthOf(units []unit) int {
	w := 0
	for _, u := range units {
		w += u.w
	}
	return w
}
