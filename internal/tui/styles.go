// Defines adaptive color and plain-mode lipgloss themes and detects NO_COLOR or dumb terminals.

package tui

import (
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

type Theme struct {
	Plain    bool
	Renderer *lipgloss.Renderer

	// Adaptive color tokens.
	Bg, Surface, SurfaceHi, Sunken        lipgloss.AdaptiveColor
	BorderColor, BorderControlColor       lipgloss.AdaptiveColor
	Fg, MutedColor, SubtleColor           lipgloss.AdaptiveColor
	AccentColor, AccentInk, AccentSubtle  lipgloss.AdaptiveColor
	OKColor, OKSubtle                     lipgloss.AdaptiveColor
	WarnColor, WarnSubtle                 lipgloss.AdaptiveColor
	ErrColor, ErrSubtle                   lipgloss.AdaptiveColor
	ApricotColor, SelBg, AlertBg, AlertFg lipgloss.AdaptiveColor

	// Core text styles.
	Body, Bold, Muted, MutedBold, Subtle lipgloss.Style
	Border, BorderControl                lipgloss.Style
	Accent, AccentPlain, AccentBorder    lipgloss.Style
	AccentUL, RailAccent                 lipgloss.Style
	OK, OKBold, Warn, WarnBold           lipgloss.Style
	Err, ErrBold, Apricot                lipgloss.Style

	// Surfaces & docks.
	SunkenStyle, SunkenBold, SunkenMuted      lipgloss.Style
	SunkenOK, SunkenWarn, SunkenErr           lipgloss.Style
	SunkenApricot, SunkenAccent               lipgloss.Style
	SurfaceStyle, SurfaceMuted, SurfaceAccent lipgloss.Style

	// Chips, badges & banners.
	BadgeAlert, BadgeTainted                  lipgloss.Style
	ChipOK, ChipWarn, ChipDanger              lipgloss.Style
	ChipNeutral, ChipMuted                    lipgloss.Style
	BannerWarn, BannerWarnIcon                lipgloss.Style
	BannerDanger, BannerDangerIcon, BannerAct lipgloss.Style

	// Diff & code blocks.
	DiffAdd, DiffDel, DiffAddSign, DiffDelSign lipgloss.Style
	Code, CodeMuted, CodeAccent                lipgloss.Style
	Dim                                        lipgloss.Style

	// Selection, fields, buttons & keycaps.
	Selected, SelMuted, SelAccent lipgloss.Style
	SelErr, SelWarn, SelOK        lipgloss.Style
	Field                         lipgloss.Style
	Btn, BtnSubtle, BtnDanger     lipgloss.Style
	Keycap, Key, KeyLabel         lipgloss.Style

	// Frame borders (non-bold).
	InputBorder, InputBorderActive, ModalBorder, Tier1ModalBorder, Tier2ModalBorder lipgloss.Style
}

func PlainEnvironment() bool {
	if _, set := os.LookupEnv("NO_COLOR"); set {
		return true
	}
	return strings.TrimSpace(strings.ToLower(os.Getenv("TERM"))) == "dumb"
}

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
		b := r.NewStyle().Border(lipgloss.ASCIIBorder())
		return Theme{
			Plain: true, Renderer: r,
			Body: p, Bold: p, Muted: p, MutedBold: p, Subtle: p,
			Border: p, BorderControl: p,
			Accent: p, AccentPlain: p, AccentBorder: p, AccentUL: p, RailAccent: p,
			OK: p, OKBold: p, Warn: p, WarnBold: p, Err: p, ErrBold: p, Apricot: p,
			SunkenStyle: p, SunkenBold: p, SunkenMuted: p,
			SunkenOK: p, SunkenWarn: p, SunkenErr: p, SunkenApricot: p, SunkenAccent: p,
			SurfaceStyle: p, SurfaceMuted: p, SurfaceAccent: p,
			BadgeAlert: p, BadgeTainted: p,
			ChipOK: p, ChipWarn: p, ChipDanger: p, ChipNeutral: p, ChipMuted: p,
			BannerWarn: p, BannerWarnIcon: p, BannerDanger: p, BannerDangerIcon: p, BannerAct: p,
			DiffAdd: p, DiffDel: p, DiffAddSign: p, DiffDelSign: p,
			Code: p, CodeMuted: p, CodeAccent: p, Dim: p,
			Selected: p, SelMuted: p, SelAccent: p, SelErr: p, SelWarn: p, SelOK: p,
			Field: p, Btn: p, BtnSubtle: p, BtnDanger: p,
			Keycap: p, Key: p, KeyLabel: p,
			InputBorder: b, InputBorderActive: b, ModalBorder: b.Padding(1, 2),
			Tier1ModalBorder: b.Padding(0, 1),
			Tier2ModalBorder: r.NewStyle().Border(lipgloss.DoubleBorder()).Padding(0, 1),
		}
	}

	s := r.NewStyle
	bg := lipgloss.AdaptiveColor{Light: "#f6f7f9", Dark: "#11161c"}
	surface := lipgloss.AdaptiveColor{Light: "#ffffff", Dark: "#182331"}
	surfaceHi := lipgloss.AdaptiveColor{Light: "#edf0f5", Dark: "#263449"}
	sunken := lipgloss.AdaptiveColor{Light: "#e9edf2", Dark: "#0b0f14"}
	border := lipgloss.AdaptiveColor{Light: "#dce1e8", Dark: "#354357"}
	borderControl := lipgloss.AdaptiveColor{Light: "#858d99", Dark: "#526275"}
	fg := lipgloss.AdaptiveColor{Light: "#161a1f", Dark: "#edf1f5"}
	muted := lipgloss.AdaptiveColor{Light: "#5b6470", Dark: "#a3b2c5"}
	subtle := lipgloss.AdaptiveColor{Light: "#717d90", Dark: "#75869b"}
	accent := lipgloss.AdaptiveColor{Light: "#006d73", Dark: "#56d6d1"}
	accentInk := lipgloss.AdaptiveColor{Light: "#ffffff", Dark: "#082527"}
	accentSubtle := lipgloss.AdaptiveColor{Light: "#d8f3f1", Dark: "#10383d"}
	ok := lipgloss.AdaptiveColor{Light: "#1a7f4b", Dark: "#5fd39a"}
	okSubtle := lipgloss.AdaptiveColor{Light: "#e5f5ec", Dark: "#102a20"}
	warn := lipgloss.AdaptiveColor{Light: "#9a5b00", Dark: "#f5b14c"}
	warnSubtle := lipgloss.AdaptiveColor{Light: "#fbf0dc", Dark: "#332610"}
	errC := lipgloss.AdaptiveColor{Light: "#b42318", Dark: "#ff7b72"}
	errSubtle := lipgloss.AdaptiveColor{Light: "#fdecea", Dark: "#3a1716"}
	apricot := lipgloss.AdaptiveColor{Light: "#d9661f", Dark: "#f5a578"}
	selBg := lipgloss.AdaptiveColor{Light: "#d8f3f1", Dark: "#153942"}
	alertBg := lipgloss.AdaptiveColor{Light: "#b42318", Dark: "#c62828"}
	alertFg := lipgloss.AdaptiveColor{Light: "#ffffff", Dark: "#ffffff"}

	return Theme{
		Plain: false, Renderer: r,

		Bg: bg, Surface: surface, SurfaceHi: surfaceHi, Sunken: sunken,
		BorderColor: border, BorderControlColor: borderControl,
		Fg: fg, MutedColor: muted, SubtleColor: subtle,
		AccentColor: accent, AccentInk: accentInk, AccentSubtle: accentSubtle,
		OKColor: ok, OKSubtle: okSubtle,
		WarnColor: warn, WarnSubtle: warnSubtle,
		ErrColor: errC, ErrSubtle: errSubtle,
		ApricotColor: apricot, SelBg: selBg, AlertBg: alertBg, AlertFg: alertFg,

		Body:          s().Foreground(fg),
		Bold:          s().Foreground(fg).Bold(true),
		Muted:         s().Foreground(muted),
		MutedBold:     s().Foreground(muted).Bold(true),
		Subtle:        s().Foreground(subtle),
		Border:        s().Foreground(border),
		BorderControl: s().Foreground(borderControl),
		Accent:        s().Foreground(accent).Bold(true),
		AccentPlain:   s().Foreground(accent),
		AccentBorder:  s().Foreground(accent),
		AccentUL:      s().Foreground(accent).Bold(true).Underline(true),
		RailAccent:    s().Foreground(accent).Bold(true),
		OK:            s().Foreground(ok),
		OKBold:        s().Foreground(ok).Bold(true),
		Warn:          s().Foreground(warn),
		WarnBold:      s().Foreground(warn).Bold(true),
		Err:           s().Foreground(errC),
		ErrBold:       s().Foreground(errC).Bold(true),
		Apricot:       s().Foreground(apricot),

		SunkenStyle:   s().Background(sunken).Foreground(fg),
		SunkenBold:    s().Background(sunken).Foreground(fg).Bold(true),
		SunkenMuted:   s().Background(sunken).Foreground(muted),
		SunkenOK:      s().Background(sunken).Foreground(ok),
		SunkenWarn:    s().Background(sunken).Foreground(warn),
		SunkenErr:     s().Background(sunken).Foreground(errC),
		SunkenApricot: s().Background(sunken).Foreground(apricot).Bold(true),
		SunkenAccent:  s().Background(sunken).Foreground(accent).Bold(true),

		SurfaceStyle:  s().Background(surface).Foreground(fg),
		SurfaceMuted:  s().Background(surface).Foreground(muted),
		SurfaceAccent: s().Background(surface).Foreground(accent).Bold(true),

		BadgeAlert:       s().Foreground(alertFg).Background(alertBg).Bold(true),
		BadgeTainted:     s().Foreground(warn).Background(warnSubtle).Bold(true),
		ChipOK:           s().Foreground(ok).Background(okSubtle).Bold(true),
		ChipWarn:         s().Foreground(warn).Background(warnSubtle).Bold(true),
		ChipDanger:       s().Foreground(errC).Background(errSubtle).Bold(true),
		ChipNeutral:      s().Foreground(fg).Background(surfaceHi),
		ChipMuted:        s().Foreground(muted).Background(surface),
		BannerWarn:       s().Foreground(fg).Background(warnSubtle),
		BannerWarnIcon:   s().Foreground(warn).Background(warnSubtle).Bold(true),
		BannerDanger:     s().Foreground(fg).Background(errSubtle),
		BannerDangerIcon: s().Foreground(errC).Background(errSubtle).Bold(true),
		BannerAct:        s().Foreground(accent).Background(errSubtle).Bold(true),

		DiffAdd:     s().Foreground(ok).Background(okSubtle),
		DiffDel:     s().Foreground(errC).Background(errSubtle),
		DiffAddSign: s().Foreground(ok).Background(okSubtle).Bold(true),
		DiffDelSign: s().Foreground(errC).Background(errSubtle).Bold(true),
		Code:        s().Foreground(fg).Background(sunken),
		CodeMuted:   s().Foreground(muted).Background(sunken),
		CodeAccent:  s().Foreground(accent).Background(sunken).Bold(true),
		Dim:         s().Foreground(subtle).Background(sunken),

		Selected:  s().Background(selBg).Foreground(fg).Bold(true),
		SelMuted:  s().Background(selBg).Foreground(muted),
		SelAccent: s().Background(selBg).Foreground(accent).Bold(true),
		SelErr:    s().Background(selBg).Foreground(errC).Bold(true),
		SelWarn:   s().Background(selBg).Foreground(warn).Bold(true),
		SelOK:     s().Background(selBg).Foreground(ok),
		Field:     s().Background(sunken).Foreground(fg).Underline(true),
		Btn:       s().Background(accent).Foreground(accentInk).Bold(true),
		BtnSubtle: s().Background(surfaceHi).Foreground(fg).Bold(true),
		BtnDanger: s().Background(alertBg).Foreground(alertFg).Bold(true),
		Keycap:    s().Background(surfaceHi).Foreground(fg).Bold(true),
		Key:       s().Foreground(fg).Bold(true),
		KeyLabel:  s().Foreground(muted),

		InputBorder:       s().Border(lipgloss.RoundedBorder()).BorderForeground(border),
		InputBorderActive: s().Border(lipgloss.RoundedBorder()).BorderForeground(accent),
		ModalBorder:       s().Border(lipgloss.RoundedBorder()).BorderForeground(accent).Padding(1, 2),
		Tier1ModalBorder:  s().Border(lipgloss.RoundedBorder()).BorderForeground(borderControl).Padding(0, 1),
		Tier2ModalBorder:  s().Border(lipgloss.DoubleBorder()).BorderForeground(errC).Padding(0, 1),
	}
}
