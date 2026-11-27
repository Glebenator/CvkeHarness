// Provides secret-masked, terminal-sanitized helpers and width-aware wrapping for TUI views.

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

func SafeLine(s string) string {
	return secrets.Mask(termui.SanitizeLine(secrets.Mask(s)))
}

func SafeText(s string) string {
	return secrets.Mask(termui.Sanitize(secrets.Mask(s)))
}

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
