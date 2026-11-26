package tui

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

const (
	maxCardLine   = 240
	maxCardBlock  = 4000
	maxCardAdvice = 1000
)

// SafeLine returns a single-line, secret-masked, terminal-sanitized string.
// Masking runs before and after sanitization so a secret split by an escape
// sequence is recognized once the sequence is stripped.
func SafeLine(s string) string {
	return secrets.Mask(termui.SanitizeLine(secrets.Mask(s)))
}

// SafeText returns a multi-line, secret-masked, terminal-sanitized string.
func SafeText(s string) string {
	return secrets.Mask(termui.Sanitize(secrets.Mask(s)))
}

// clipDisplay truncates plain single-line text to at most maxWidth cells.
func clipDisplay(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	if ansi.StringWidth(s) <= maxWidth {
		return s
	}
	if maxWidth == 1 {
		return "…"
	}
	return ansi.Truncate(s, maxWidth, "…")
}

// wrapPlain wraps already-sanitized text so no line exceeds width display cells.
// Tabs expand to 4 spaces; unbroken lines longer than width are hard-broken.
func wrapPlain(s string, width int) []string {
	if width <= 0 {
		return []string{""}
	}
	lines := strings.Split(ansi.Wrap(strings.ReplaceAll(s, "\t", "    "), width, ""), "\n")
	for i, l := range lines {
		if ansi.StringWidth(l) > width {
			lines[i] = ansi.Truncate(l, width, "")
		}
	}
	return lines
}

// clampFrame ensures every physical line has display width <= width.
func clampFrame(rendered string, width int) string {
	if width <= 0 {
		return ""
	}
	lines := strings.Split(rendered, "\n")
	for i, line := range lines {
		if ansi.StringWidth(line) > width {
			lines[i] = ansi.Truncate(line, width, "")
		}
	}
	return strings.Join(lines, "\n")
}

func cardLine(s string, maxRunes int) string {
	m := secrets.Mask(strings.TrimSpace(termui.SanitizeLine(SafeText(s))))
	return capRunes(secrets.Mask(revealHidden(m, false)), maxRunes)
}

func cardIdent(s string, maxRunes int) string {
	m := secrets.Mask(strings.TrimSpace(termui.SanitizeLine(SafeText(s))))
	return capRunes(secrets.Mask(revealHidden(m, true)), maxRunes)
}

func cardBlock(s string, maxRunes int) string {
	m := strings.TrimRight(secrets.Mask(revealHidden(strings.ReplaceAll(SafeText(s), "\t", "    "), false)), "\n")
	if strings.TrimSpace(m) == "" {
		return ""
	}
	return capRunes(m, maxRunes)
}

func capRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	n := utf8.RuneCountInString(s)
	if n <= maxRunes {
		return s
	}
	cut, rem := 0, maxRunes
	for i := range s {
		if rem == 0 {
			cut = i
			break
		}
		rem--
	}
	return s[:cut] + "… (" + strconv.Itoa(n-maxRunes) + " more characters)"
}

func revealHidden(s string, asciiOnly bool) string {
	var b strings.Builder
	changed, marks := false, -1
	for i, r := range s {
		hidden := false
		switch {
		case asciiOnly && r >= utf8.RuneSelf:
			hidden = true
		case r == utf8.RuneError || r < utf8.RuneSelf:
			marks = -1
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				marks = 0
			}
		case isInvisibleRune(r):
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
		if hidden {
			fmt.Fprintf(&b, "<U+%04X>", r)
		} else if changed {
			b.WriteRune(r)
		}
	}
	if !changed {
		return s
	}
	return b.String()
}

func isInvisibleRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) || (r >= 0xFE00 && r <= 0xFE0F) ||
		(r >= 0xE0100 && r <= 0xE01EF) || (r >= 0x180B && r <= 0x180F) ||
		r == 0x034F || r == 0x115F || r == 0x1160 || r == 0x3164 || r == 0xFFA0 || r == 0x2800 ||
		r == 0x2028 || r == 0x2029 || (unicode.Is(unicode.Zs, r) && r != ' ')
}

func wrapGuttered(firstPrefix, contPrefix, text string, width int) []string {
	if width <= 0 {
		return []string{""}
	}
	wrapped := wrapPlain(text, max(4, width-max(ansi.StringWidth(firstPrefix), ansi.StringWidth(contPrefix))))
	out := make([]string, len(wrapped))
	for i, l := range wrapped {
		p := contPrefix
		if i == 0 {
			p = firstPrefix
		}
		out[i] = clampFrame(p+l, width)
	}
	return out
}
