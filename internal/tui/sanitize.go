package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/approval"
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

// cardLine, cardIdent and cardBlock render untrusted Effect Card fields
// exactly as the CLI card does (approval.CleanLine / CleanIdent / CleanText),
// capped to maxRunes.
func cardLine(s string, maxRunes int) string {
	return approval.CapRunes(approval.CleanLine(s), maxRunes)
}

func cardIdent(s string, maxRunes int) string {
	return approval.CapRunes(approval.CleanIdent(s), maxRunes)
}

func cardBlock(s string, maxRunes int) string {
	m := strings.TrimRight(approval.CleanText(s), "\n")
	if strings.TrimSpace(m) == "" {
		return ""
	}
	return approval.CapRunes(m, maxRunes)
}

// wrapRows wraps already-sanitised text to width w (prefix included) and
// styles each row, so commands and next steps are never clipped.
func wrapRows(prefix string, st lipgloss.Style, text string, w int) []string {
	lines := wrapPlain(text, max(8, w-ansi.StringWidth(prefix)))
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = prefix + st.Render(l)
	}
	return out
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
