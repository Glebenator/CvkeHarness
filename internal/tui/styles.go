package tui

import (
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// Theme holds all lipgloss styles bound to a specific lipgloss.Renderer so
// tests can pin a deterministic color profile without mutating global state.
type Theme struct {
	Plain    bool
	Renderer *lipgloss.Renderer

	// Text & chrome styles.
	Body, Bold, Muted, Subtle, Accent, AccentUL, OK, Warn, WarnBold, Err, ErrBold lipgloss.Style
	// High-contrast security badges and selection highlight.
	BadgeAlert, BadgeTainted, Selected lipgloss.Style
	// Borders.
	InputBorder, InputBorderActive, ModalBorder, Tier1ModalBorder, Tier2ModalBorder lipgloss.Style
}

// PlainEnvironment reports whether NO_COLOR is set or TERM is "dumb".
func PlainEnvironment() bool {
	if _, set := os.LookupEnv("NO_COLOR"); set {
		return true
	}
	return strings.TrimSpace(strings.ToLower(os.Getenv("TERM"))) == "dumb"
}

// NewTheme builds a Theme using adaptive colors (safe on light and dark
// terminals). When plain is true, all styles render without ANSI escapes.
func NewTheme(plain bool, r *lipgloss.Renderer) Theme {
	if r == nil {
		r = lipgloss.NewRenderer(io.Discard)
		if plain {
			r.SetColorProfile(termenv.Ascii)
		} else {
			r.SetColorProfile(termenv.ANSI256)
		}
	}
	if plain {
		r.SetColorProfile(termenv.Ascii)
		p := r.NewStyle()
		b := r.NewStyle().Border(lipgloss.NormalBorder())
		return Theme{
			Plain: true, Renderer: r,
			Body: p, Bold: p, Muted: p, Subtle: p, Accent: p, AccentUL: p, OK: p, Warn: p, WarnBold: p, Err: p, ErrBold: p,
			BadgeAlert: p, BadgeTainted: p, Selected: p,
			InputBorder: b, InputBorderActive: b, ModalBorder: b.Padding(1, 2),
			Tier1ModalBorder: b.Padding(0, 1),
			Tier2ModalBorder: r.NewStyle().Border(lipgloss.DoubleBorder()).Padding(0, 1),
		}
	}

	s := r.NewStyle
	fg := lipgloss.AdaptiveColor{Light: "#1f2328", Dark: "#e6edf3"}
	muted := lipgloss.AdaptiveColor{Light: "#59636e", Dark: "#8b949e"}
	subtle := lipgloss.AdaptiveColor{Light: "#afb8c1", Dark: "#484f58"}
	accent := lipgloss.AdaptiveColor{Light: "#0969da", Dark: "#58a6ff"}
	ok := lipgloss.AdaptiveColor{Light: "#1a7f37", Dark: "#3fb950"}
	warn := lipgloss.AdaptiveColor{Light: "#9a6700", Dark: "#d29922"}
	errC := lipgloss.AdaptiveColor{Light: "#cf222e", Dark: "#f85149"}
	selBg := lipgloss.AdaptiveColor{Light: "#ddf4ff", Dark: "#1f2d3d"}
	alertBg := lipgloss.AdaptiveColor{Light: "#cf222e", Dark: "#da3633"}
	alertFg := lipgloss.AdaptiveColor{Light: "#ffffff", Dark: "#ffffff"}
	taintBg := lipgloss.AdaptiveColor{Light: "#9a6700", Dark: "#d29922"}
	taintFg := lipgloss.AdaptiveColor{Light: "#ffffff", Dark: "#161b22"}

	return Theme{
		Plain: false, Renderer: r,
		Body:              s().Foreground(fg),
		Bold:              s().Foreground(fg).Bold(true),
		Muted:             s().Foreground(muted),
		Subtle:            s().Foreground(subtle),
		Accent:            s().Foreground(accent).Bold(true),
		AccentUL:          s().Foreground(accent).Bold(true).Underline(true),
		OK:                s().Foreground(ok),
		Warn:              s().Foreground(warn),
		WarnBold:          s().Foreground(warn).Bold(true),
		Err:               s().Foreground(errC),
		ErrBold:           s().Foreground(errC).Bold(true),
		BadgeAlert:        s().Foreground(alertFg).Background(alertBg).Bold(true),
		BadgeTainted:      s().Foreground(taintFg).Background(taintBg).Bold(true),
		Selected:          s().Background(selBg).Foreground(fg).Bold(true),
		InputBorder:       s().Border(lipgloss.RoundedBorder()).BorderForeground(subtle),
		InputBorderActive: s().Border(lipgloss.RoundedBorder()).BorderForeground(accent),
		ModalBorder:       s().Border(lipgloss.RoundedBorder()).BorderForeground(accent).Padding(1, 2),
		Tier1ModalBorder:  s().Border(lipgloss.RoundedBorder()).BorderForeground(accent).Padding(0, 1),
		Tier2ModalBorder:  s().Border(lipgloss.DoubleBorder()).BorderForeground(errC).Padding(0, 1),
	}
}
