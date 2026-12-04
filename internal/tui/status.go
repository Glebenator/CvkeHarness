// Renders the persistent top status bar with target, sandbox, taint, and policy badges.

package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type StatusInfo struct {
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

type styledBadge struct {
	text  string
	style lipgloss.Style
}

func (b styledBadge) render() string { return b.style.Render(b.text) }
func (b styledBadge) width() int     { return ansi.StringWidth(b.text) }

func RenderStatusBar(info StatusInfo, theme Theme, width int) string {
	if width <= 0 {
		return ""
	}
	conn := connBadge(info.Conn, theme)
	for _, compact := range []bool{false, true} {
		badges := []styledBadge{
			targetBadge(info.Target, theme, compact, max(16, width/3)),
			sandboxBadge(info.Sandbox, theme, compact),
			taintBadge(info.Taint, theme, compact, max(18, width/3)),
			profileBadge(info, theme, compact),
			conn,
		}
		total := max(0, len(badges)-1)
		for _, b := range badges {
			total += b.width()
		}
		if total <= width {
			parts := make([]string, len(badges))
			for i, b := range badges {
				parts[i] = b.render()
			}
			return clampFrame(strings.Join(parts, " "), width)
		}
	}
	prof := profileBadge(info, theme, true)
	target := targetBadge(info.Target, theme, true, max(12, width-prof.width()-conn.width()-2))
	line1 := ansi.Truncate(target.render()+" "+prof.render()+" "+conn.render(), width, "")
	sbx := sandboxBadge(info.Sandbox, theme, true)
	line2 := ansi.Truncate(sbx.render()+" "+taintBadge(info.Taint, theme, true, max(14, width-sbx.width()-1)).render(), width, "")
	return clampFrame(line1+"\n"+line2, width)
}

func connBadge(st connection.State, theme Theme) styledBadge {
	label := st.Label()
	if theme.Plain {
		prefix := map[connection.Tone]string{connection.ToneOK: "ok: ", connection.ToneWarn: "warning: ", connection.ToneDanger: "error: "}[st.Tone()]
		return styledBadge{text: prefix + label, style: theme.Body}
	}
	switch st.Tone() {
	case connection.ToneOK:
		return styledBadge{text: "● " + label, style: theme.OK}
	case connection.ToneWarn:
		return styledBadge{text: "● " + label, style: theme.Warn}
	case connection.ToneDanger:
		return styledBadge{text: "● " + label, style: theme.Err}
	}
	return styledBadge{text: "○ " + label, style: theme.Muted}
}

func targetBadge(t approval.Target, theme Theme, compact bool, maxWidth int) styledBadge {
	host := fallback(SafeLine(strings.TrimSpace(t.Host)), "localhost")
	env := SafeLine(strings.TrimSpace(t.Environment))
	style := theme.Bold
	var suffix string
	switch {
	case t.Verified && env != "":
		suffix = " · " + strings.ToUpper(env) + "]"
		e := strings.ToLower(env)
		if e == "prod" || e == "production" || strings.HasPrefix(e, "prod-") || strings.HasSuffix(e, "-prod") {
			style = theme.BadgeAlert
		}
	case env != "" && compact:
		suffix = " · " + env + "?]"
	case env != "":
		suffix = " · " + env + " (unverified)]"
	case compact:
		suffix = " · unverified]"
	default:
		suffix = " · env unverified]"
	}
	if room := maxWidth - 1 - ansi.StringWidth(suffix); ansi.StringWidth(host) > room {
		host = clipDisplay(host, max(4, room))
	}
	label := "[" + host + suffix
	if ansi.StringWidth(label) > maxWidth && maxWidth >= 6 {
		label = "[" + clipDisplay(label[1:len(label)-1], maxWidth-2) + "]"
	}
	return styledBadge{text: label, style: style}
}

func sandboxBadge(st sandbox.Status, theme Theme, compact bool) styledBadge {
	if !st.Available {
		return styledBadge{text: "[SANDBOX: UNCONFINED]", style: theme.BadgeAlert}
	}
	mech := fallback(strings.ToUpper(SafeLine(strings.TrimSpace(st.Mechanism))), "CONFINED")
	if compact {
		return styledBadge{text: "[SBX: " + mech + "]", style: theme.OK.Bold(true)}
	}
	return styledBadge{text: "[SANDBOX: " + mech + "]", style: theme.OK.Bold(true)}
}

func taintBadge(sources []approval.TaintSource, theme Theme, compact bool, maxWidth int) styledBadge {
	if len(sources) == 0 {
		return styledBadge{text: "[TAINT: CLEAN]", style: theme.Bold}
	}
	first := fallback(SafeLine(strings.TrimSpace(sources[0].Label)), "untrusted")
	prefix, sep := fmt.Sprintf("[TAINT: TAINTED (%d)", len(sources)), " · "
	if compact {
		prefix, sep = fmt.Sprintf("[TAINTED (%d)", len(sources)), ": "
	}
	if avail := maxWidth - ansi.StringWidth(prefix) - ansi.StringWidth(sep) - 1; avail >= 6 {
		return styledBadge{text: prefix + sep + clipDisplay(first, avail) + "]", style: theme.BadgeTainted}
	}
	return styledBadge{text: prefix + "]", style: theme.BadgeTainted}
}

func profileBadge(info StatusInfo, theme Theme, compact bool) styledBadge {
	if info.Blocked {
		return styledBadge{text: "[SESSION BLOCKED]", style: theme.BadgeAlert}
	}
	name := fallback(SafeLine(strings.TrimSpace(string(info.Profile))), string(sp.ProfileReasonable))
	if compact {
		return styledBadge{text: "[" + name + "]", style: theme.Muted}
	}
	if h := shortID(info.PolicyHash); h != "" {
		name += " · " + h[:min(8, len(h))]
	}
	return styledBadge{text: "[PROFILE: " + name + "]", style: theme.Muted}
}

func plainTonePrefix(t connection.Tone) string {
	switch t {
	case connection.ToneOK:
		return "ok: "
	case connection.ToneDanger:
		return "error: "
	}
	return "warning: "
}
