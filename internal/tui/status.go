// Renders the persistent single-row top status bar with priority-drop responsive layout.

package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type StatusInfo struct {
	WorkDir     string
	AutoChanges bool
	Target      approval.Target
	Sandbox     sandbox.Status
	SandboxMode config.SandboxMode
	Taint       []approval.TaintSource
	Profile     sp.Profile
	PolicyHash  string
	Blocked     bool
	Model       string
	Conn        connection.State
}

const autoReadsNote = "reads run unconfined"

// RenderStatusBar renders a single-row status bar at every width using priority drop:
// 0 full · 1 no environment text · 2 no "reads ask first" · 3 no "Profile" label ·
// 4 no taint count · 5 no profile name · 6 host clipped to fit · 7 short safety words ·
// 8 no host. Production, sandbox off, session blocked, taint and the connection word are never dropped.
func RenderStatusBar(info StatusInfo, theme Theme, width int) string {
	if width <= 0 {
		return ""
	}
	host := fallback(SafeLine(strings.TrimSpace(info.Target.Host)), "localhost")
	env := envDisplayInfo(info.Target.Environment, info.Target.Verified)
	sbxOn := info.Sandbox.Available
	sbxNote := "reads ask first"
	switch {
	case info.SandboxMode == config.SandboxRequired:
		sbxNote = "reads are blocked"
	case info.Profile == sp.ProfileAuto:
		sbxNote = autoReadsNote
	}
	taintN := len(info.Taint)
	profName := profileTitle(info.Profile)
	if profName == "" {
		profName = profileTitle(sp.ProfileReasonable)
	}
	connLabel := info.Conn.Label()
	connTone := info.Conn.Tone()

	type builtBar struct {
		left  []cellSpan
		right []cellSpan
	}

	build := func(level int, hostText string) builtBar {
		short := level >= 7
		showHost := level < 8
		if theme.Plain {
			var parts []string
			hostPart := ""
			if showHost {
				hostPart = hostText
			}
			if env.prod {
				tag := "[Production]"
				if short {
					tag = "[Prod]"
				}
				if hostPart != "" {
					hostPart += " " + tag
				} else {
					hostPart = tag
				}
			} else if level < 1 && showHost {
				hostPart += " · " + env.text
			}
			if hostPart != "" {
				parts = append(parts, hostPart)
			}
			if sbxOn {
				if short {
					parts = append(parts, "Sandbox")
				} else {
					parts = append(parts, "Sandbox: on")
				}
			} else {
				s := "Sandbox: off"
				if short {
					s = "no sandbox"
				}
				if level < 2 {
					s += ", " + sbxNote
				}
				parts = append(parts, s)
			}
			if info.Blocked {
				if short {
					parts = append(parts, "error: blocked")
				} else {
					parts = append(parts, "error: session blocked")
				}
			} else if level < 5 {
				if level < 3 {
					parts = append(parts, "Profile: "+profName)
				} else {
					parts = append(parts, profName)
				}
			}
			if taintN > 0 {
				tStr := "warning: tainted"
				if short {
					tStr = "tainted"
				}
				if level < 4 && taintN > 1 {
					tStr += fmt.Sprintf(" (%d)", taintN)
				}
				parts = append(parts, tStr)
			}
			parts = append(parts, plainTonePrefix(connTone)+connLabel)
			sep := " | "
			if level >= 7 {
				sep = "  "
			}
			return builtBar{left: []cellSpan{span(" "+strings.Join(parts, sep), theme.Body)}}
		}

		sep := "   "
		if level >= 3 {
			sep = "  "
		}
		var segs [][]cellSpan
		var hostSeg []cellSpan
		if showHost {
			hostSeg = append(hostSeg, spanBg(hostText, theme.SunkenBold))
		}
		if env.prod {
			if len(hostSeg) > 0 {
				hostSeg = append(hostSeg, spanBg(" ", theme.SunkenStyle))
			}
			tag := "Production"
			if short {
				tag = "Prod"
			}
			hostSeg = append(hostSeg, chipSpan(theme, tag, chipDanger))
		} else if level < 1 && showHost {
			hostSeg = append(hostSeg, spanBg(" · "+env.text, theme.SunkenMuted))
		}
		if len(hostSeg) > 0 {
			segs = append(segs, hostSeg)
		}

		var sbxSeg []cellSpan
		if sbxOn {
			lbl := " Sandbox on"
			if short {
				lbl = " Sandbox"
			}
			sbxSeg = []cellSpan{spanBg("●", theme.SunkenOK), spanBg(lbl, theme.SunkenStyle)}
		} else {
			lbl := " Sandbox off"
			if short {
				lbl = " No sandbox"
			}
			sbxSeg = []cellSpan{spanBg("●", theme.SunkenWarn), spanBg(lbl, theme.SunkenStyle)}
			if level < 2 {
				sbxSeg = append(sbxSeg, spanBg(" · "+sbxNote, theme.SunkenMuted))
			}
		}
		segs = append(segs, sbxSeg)

		if info.Blocked {
			lbl := "Session blocked"
			if short {
				lbl = "Blocked"
			}
			segs = append(segs, []cellSpan{chipSpan(theme, lbl, chipDanger)})
		} else if level < 5 {
			var ps []cellSpan
			if level < 3 {
				ps = append(ps, spanBg("Profile ", theme.SunkenMuted))
			}
			ps = append(ps, spanBg(profName, theme.SunkenStyle))
			segs = append(segs, ps)
		}

		if taintN > 0 {
			tTxt := "▲ Tainted"
			if level < 4 && taintN > 1 {
				tTxt += fmt.Sprintf(" (%d)", taintN)
			}
			segs = append(segs, []cellSpan{chipSpan(theme, tTxt, chipWarn)})
		}

		left := append([]cellSpan{spanBg(" ", theme.SunkenStyle)}, joinSpanGroups(segs, spanBg(sep, theme.SunkenStyle))...)
		dotGlyph := "●"
		dotStyle := theme.SunkenMuted
		lblStyle := theme.SunkenStyle
		switch connTone {
		case connection.ToneOK:
			dotStyle = theme.SunkenOK
		case connection.ToneWarn:
			dotStyle = theme.SunkenWarn
		case connection.ToneDanger:
			dotStyle = theme.SunkenErr
		default:
			dotGlyph = "○"
			lblStyle = theme.SunkenMuted
		}
		right := []cellSpan{
			spanBg(dotGlyph, dotStyle),
			spanBg(" "+connLabel, lblStyle),
			spanBg(" ", theme.SunkenStyle),
		}
		return builtBar{left: left, right: right}
	}

	fits := func(b builtBar) bool {
		rw := spansWidth(b.right)
		if rw > 0 {
			return spansWidth(b.left)+2+rw <= width
		}
		return spansWidth(b.left) <= width
	}

	emit := func(b builtBar) string {
		if theme.Plain {
			return clampFrame(renderSpans(theme, clipSpans(b.left, width)), width)
		}
		lw, rw := spansWidth(b.left), spansWidth(b.right)
		if lw+2+rw <= width {
			all := make([]cellSpan, 0, len(b.left)+1+len(b.right))
			all = append(all, b.left...)
			all = append(all, spanBg(strings.Repeat(" ", width-lw-rw), theme.SunkenStyle))
			all = append(all, b.right...)
			return clampFrame(renderSpans(theme, all), width)
		}
		merged := make([]cellSpan, 0, len(b.left)+1+len(b.right))
		merged = append(merged, b.left...)
		merged = append(merged, spanBg("  ", theme.SunkenStyle))
		merged = append(merged, b.right...)
		return clampFrame(renderSpans(theme, padSpans(clipSpans(merged, width), width, theme.SunkenStyle, true)), width)
	}

	for level := 0; level <= 8; level++ {
		h := host
		if level == 6 || level == 7 {
			rest := build(level, "")
			rw := spansWidth(rest.right)
			avail := width - spansWidth(rest.left)
			if rw > 0 {
				avail -= 2 + rw
			}
			if avail < 6 {
				continue
			}
			h = clipDisplay(host, min(ansi.StringWidth(host), avail))
		}
		b := build(level, h)
		if fits(b) || level == 8 {
			return emit(b)
		}
	}
	return ""
}

func plainTonePrefix(t connection.Tone) string {
	switch t {
	case connection.ToneOK:
		return "ok: "
	case connection.ToneDanger:
		return "error: "
	case connection.ToneWarn:
		return "warning: "
	}
	return ""
}
