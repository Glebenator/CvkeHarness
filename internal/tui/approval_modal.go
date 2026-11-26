package tui

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/approval"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// DefaultInputGuard is the minimum time an approval modal must be rendered
// before keypresses are accepted, preventing type-ahead approval.
const DefaultInputGuard = 150 * time.Millisecond

type approvalTickMsg struct {
	seq uint64
	id  string
}

type cardMeta struct {
	tier          approval.Tier
	prod, suspEnv bool
	tier2Reasons  string
	reversibility string
	salient       string
	targets       []string
	otherTargets  int
}

func inspectCard(card approval.EffectCard) cardMeta {
	tier, salient, targets := approval.EffectiveTier(card), approval.SalientTarget(card), approval.Targets(card)
	others := 0
	for _, t := range targets {
		if t != salient {
			others++
		}
	}
	probe := approval.EffectCard{
		Target:        approval.Target{Host: "h", Environment: card.Target.Environment, Verified: card.Target.Verified},
		Reversibility: card.Reversibility, Tier: card.Tier, Confined: card.Confined, DryRun: card.DryRun,
	}
	if card.Tainted() {
		probe.Taint = []approval.TaintSource{{Label: "t"}}
	}
	for _, ch := range card.Changes {
		probe.Changes = append(probe.Changes, approval.Change{Action: ch.Action, Stateful: ch.Stateful})
	}
	for _, e := range card.Effects {
		probe.Effects = append(probe.Effects, sp.Effect{Setting: e.Setting})
	}
	meta := cardMeta{tier: tier, salient: salient, targets: targets, otherTargets: others, reversibility: "Cannot be undone automatically"}
	for _, line := range strings.Split(approval.FormatCard(approval.Request{Card: probe}, approval.FormatOptions{Width: 256}), "\n") {
		if rest, ok := strings.CutPrefix(line, "Reversibility:"); ok {
			meta.reversibility = strings.TrimSpace(rest)
		} else if rest, ok := strings.CutPrefix(line, "Why Tier 2:"); ok {
			meta.tier2Reasons = strings.TrimSpace(rest)
			for _, part := range strings.Split(meta.tier2Reasons, ",") {
				switch strings.TrimSpace(part) {
				case "PROD target":
					meta.prod = true
				case "suspicious environment label":
					meta.suspEnv = true
				}
			}
		}
	}
	return meta
}

// ApprovalModal renders a structured Effect Card for Tier 1 or Tier 2 approval.
type ApprovalModal struct {
	seq                                    uint64
	pending                                PendingApproval
	meta                                   cardMeta
	theme                                  Theme
	nowFn                                  func() time.Time
	guard                                  time.Duration
	onResolve                              func(approval.Decision, error) tea.Cmd
	rendered, effectsExpanded, scrollToEnd bool
	resolved                               bool
	renderedAt                             time.Time
	input                                  string
	scroll, lastBodyH                      int
}

// NewApprovalModal constructs an Effect Card modal for pending.
func NewApprovalModal(pending PendingApproval, seq uint64, theme Theme, now func() time.Time, guard time.Duration, onResolve func(approval.Decision, error)) *ApprovalModal {
	var wrap func(approval.Decision, error) tea.Cmd
	if onResolve != nil {
		wrap = func(d approval.Decision, err error) tea.Cmd {
			onResolve(d, err)
			return nil
		}
	}
	return newApprovalModalCmd(pending, seq, theme, now, guard, wrap)
}

func newApprovalModalCmd(pending PendingApproval, seq uint64, theme Theme, now func() time.Time, guard time.Duration, onResolve func(approval.Decision, error) tea.Cmd) *ApprovalModal {
	if now == nil {
		now = time.Now
	}
	return &ApprovalModal{
		seq: seq, pending: pending, meta: inspectCard(pending.Request.Card),
		theme: theme, nowFn: now, guard: max(0, guard), onResolve: onResolve, lastBodyH: 8,
	}
}

func (m *ApprovalModal) Title() string {
	if m.meta.tier == approval.Tier2 {
		return "High-risk — type the name to confirm"
	}
	return "Approve once"
}
func (m *ApprovalModal) Seq() uint64       { return m.seq }
func (m *ApprovalModal) RequestID() string { return m.pending.ID }
func (m *ApprovalModal) Init() tea.Cmd     { return m.tickCmd() }
func (m *ApprovalModal) inputReady() bool {
	return m.rendered && m.nowFn().Sub(m.renderedAt) >= m.guard
}
func (m *ApprovalModal) expired() bool {
	exp := m.pending.Request.ExpiresAt
	return !exp.IsZero() && !m.nowFn().Before(exp)
}
func (m *ApprovalModal) blockedReason() string {
	return SafeLine(strings.TrimSpace(m.pending.BlockedReason))
}
func (m *ApprovalModal) blocked() bool { return m.blockedReason() != "" }

func (m *ApprovalModal) tickCmd() tea.Cmd {
	if m.pending.Request.ExpiresAt.IsZero() || m.resolved || m.expired() {
		return nil
	}
	seq, id := m.seq, m.pending.ID
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return approvalTickMsg{seq: seq, id: id} })
}

func (m *ApprovalModal) Hints() []KeyHint {
	nav := []KeyHint{{Key: "↑↓/PgUp/Dn", Label: "scroll"}, {Key: "Ctrl+E", Label: "effects"}, {Key: "Esc/Ctrl+C", Label: "cancel turn"}}
	switch {
	case m.expired() || m.blocked():
		return []KeyHint{{Key: "r/Enter", Label: "dismiss"}, nav[0], nav[2]}
	case m.meta.tier == approval.Tier1:
		return append([]KeyHint{{Key: "a", Label: "approve once"}, {Key: "r/n", Label: "reject"}}, nav...)
	case m.meta.salient == "":
		return append([]KeyHint{{Key: "r/n", Label: "reject"}}, nav...)
	default:
		return append([]KeyHint{{Key: "Enter", Label: "confirm"}, {Key: "Ctrl+R", Label: "reject"}}, nav...)
	}
}

func (m *ApprovalModal) finish(dec approval.Decision, err error) (Modal, bool, tea.Cmd) {
	if m.resolved {
		return m, true, nil
	}
	m.resolved, dec.Tier, dec.Channel = true, m.meta.tier, "tui"
	var cmd tea.Cmd
	if m.onResolve != nil {
		cmd = m.onResolve(dec, err)
	} else if m.pending.ResolveCmd != nil {
		cmd = m.pending.ResolveCmd(dec, err)
	} else if m.pending.Resolve != nil {
		m.pending.Resolve(dec, err)
	}
	return m, true, cmd
}

func (m *ApprovalModal) Update(msg tea.Msg) (Modal, bool, tea.Cmd) {
	switch msg := msg.(type) {
	case approvalTickMsg:
		if msg.seq == m.seq && msg.id == m.pending.ID && !m.resolved {
			return m, false, m.tickCmd()
		}
	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, false, nil
}

func (m *ApprovalModal) handleKey(k tea.KeyMsg) (Modal, bool, tea.Cmd) {
	if !m.inputReady() {
		return m, false, nil
	}
	ks := k.String()
	switch ks {
	case "up":
		m.scroll, m.scrollToEnd = max(0, m.scroll-1), false
		return m, false, nil
	case "down":
		m.scroll, m.scrollToEnd = m.scroll+1, false
		return m, false, nil
	case "pgup":
		m.scroll, m.scrollToEnd = max(0, m.scroll-max(1, m.lastBodyH-1)), false
		return m, false, nil
	case "pgdown":
		m.scroll, m.scrollToEnd = m.scroll+max(1, m.lastBodyH-1), false
		return m, false, nil
	case "home":
		m.scroll, m.scrollToEnd = 0, false
		return m, false, nil
	case "end":
		m.scrollToEnd = true
		return m, false, nil
	case "ctrl+e":
		m.effectsExpanded = !m.effectsExpanded
		return m, false, nil
	case "esc", "ctrl+c":
		return m.finish(approval.Decision{Outcome: approval.Cancelled, Note: "operator cancelled"}, approval.ErrOperatorCancelled)
	}
	if m.expired() {
		if ks == "a" || ks == "r" || ks == "n" || ks == "enter" || ks == "ctrl+r" || ks == " " {
			return m.finish(approval.Decision{Outcome: approval.Rejected, Note: "request expired"}, nil)
		}
		return m, false, nil
	}
	if reason := m.blockedReason(); reason != "" {
		if ks == "r" || ks == "n" || ks == "enter" || ks == "ctrl+r" || ks == " " {
			return m.finish(approval.Decision{Outcome: approval.Rejected, Note: reason}, nil)
		}
		return m, false, nil
	}
	if m.meta.tier == approval.Tier1 {
		if !k.Paste && k.Type == tea.KeyRunes && len(k.Runes) == 1 && k.Runes[0] == 'a' {
			return m.finish(approval.Decision{Outcome: approval.Approved}, nil)
		}
		return m.finish(approval.Decision{Outcome: approval.Rejected}, nil)
	}
	if m.meta.salient == "" {
		if ks == "r" || ks == "n" || ks == "enter" || ks == "ctrl+r" {
			return m.finish(approval.Decision{Outcome: approval.Rejected, Note: "no acceptable salient target"}, nil)
		}
		return m, false, nil
	}
	switch k.Type {
	case tea.KeyCtrlR:
		return m.finish(approval.Decision{Outcome: approval.Rejected}, nil)
	case tea.KeyCtrlU:
		m.input = ""
	case tea.KeyBackspace:
		if len(m.input) > 0 {
			_, sz := utf8.DecodeLastRuneInString(m.input)
			m.input = m.input[:len(m.input)-sz]
		}
	case tea.KeySpace:
		if len(m.input) < 128 {
			m.input += " "
		}
	case tea.KeyRunes:
		for _, r := range k.Runes {
			if r >= 0x20 && r != 0x7f && len(m.input) < 128 {
				m.input += string(r)
			}
		}
	case tea.KeyEnter:
		if m.input == m.meta.salient {
			if m.expired() {
				return m.finish(approval.Decision{Outcome: approval.Rejected, Note: "request expired"}, nil)
			}
			return m.finish(approval.Decision{Outcome: approval.Approved}, nil)
		}
	}
	return m, false, nil
}

func (m *ApprovalModal) View(maxWidth, maxHeight int) string {
	if !m.rendered {
		m.rendered, m.renderedAt = true, m.nowFn()
	}
	if maxWidth <= 0 || maxHeight <= 0 {
		return ""
	}
	frameW := min(max(24, maxWidth-2), 92)
	if frameW+2 > maxWidth {
		frameW = max(1, maxWidth-2)
	}
	innerW, maxInnerH := max(16, frameW-2), max(6, maxHeight-2)
	top, bottom, body := m.renderTop(innerW), m.renderBottom(innerW), m.renderBody(innerW)

	bodyH := max(1, maxInnerH-len(top)-len(bottom)-1)
	maxScroll := max(0, len(body)-bodyH)
	if m.scrollToEnd {
		m.scroll = maxScroll
	}
	m.scroll, m.lastBodyH = min(max(0, m.scroll), maxScroll), bodyH
	vis := body[m.scroll:min(len(body), m.scroll+bodyH)]

	rows := append(append(append(top, m.renderDivider(innerW, m.scroll, len(vis), len(body))), vis...), bottom...)
	if len(rows) > maxInnerH {
		rows = append(rows[:min(max(1, maxInnerH-len(bottom)), len(rows))], bottom...)
		rows = rows[:min(len(rows), maxInnerH)]
	}
	border := m.theme.Tier1ModalBorder
	if m.meta.tier == approval.Tier2 {
		border = m.theme.Tier2ModalBorder
	}
	return clampFrame(border.Width(frameW).Render(strings.Join(rows, "\n")), maxWidth)
}

func (m *ApprovalModal) renderTop(w int) []string {
	card := m.pending.Request.Card
	hdr := m.theme.Accent.Render("APPROVAL REQUIRED — Approve once (Tier 1)")
	if m.meta.tier == approval.Tier2 {
		hdr = m.theme.BadgeAlert.Render("!! HIGH-RISK — Type the name to confirm (Tier 2) !!")
	}
	var rows []string
	if remText, remStyle := m.remainingBadge(); remText != "" {
		right := remStyle.Render(remText)
		if gap := w - ansi.StringWidth(hdr) - ansi.StringWidth(right); gap >= 2 {
			hdr += strings.Repeat(" ", gap) + right
		} else {
			rows, hdr = append(rows, clampFrame(hdr, w)), right
		}
	}
	rows = append(rows, clampFrame(hdr, w))

	if card.Tainted() {
		labels := make([]string, len(card.Taint))
		for i, src := range card.Taint {
			labels[i] = fallback(cardIdent(src.Label, maxCardLine), "untrusted input")
		}
		for _, l := range wrapGuttered("", "  │ ", "[TAINTED BY: "+strings.Join(labels, ", ")+"]", w) {
			rows = append(rows, m.theme.BadgeTainted.Render(l))
		}
		rows = append(rows, m.theme.Warn.Render(clipDisplay("this session has read untrusted content; check the request carefully", w)))
	}

	ver := "unverified"
	if card.Target.Verified {
		ver = "VERIFIED"
	}
	targetVal := fmt.Sprintf("%s · %s (%s)", fallback(cardIdent(card.Target.Host, maxCardLine), "unknown host"), fallback(cardIdent(card.Target.Environment, maxCardLine), "unknown env"), ver)
	if m.meta.prod {
		targetVal += " " + m.theme.BadgeAlert.Render("[PROD]")
	} else if m.meta.suspEnv {
		targetVal += " " + m.theme.ErrBold.Render("[SUSPICIOUS ENV]")
	}
	rows = append(rows, clampFrame(m.theme.Bold.Render("Target: ")+targetVal, w))

	revStyle := m.theme.Body
	if card.Reversibility == approval.Irreversible || card.Reversibility == approval.ReversibilityUnknown {
		revStyle = m.theme.ErrBold
	} else if card.Reversibility == approval.Recoverable {
		revStyle = m.theme.OK
	}
	rows = append(rows, clampFrame(m.theme.Bold.Render("Reversibility: ")+revStyle.Render(m.meta.reversibility), w))

	if m.meta.tier == approval.Tier2 && m.meta.tier2Reasons != "" {
		for _, l := range wrapGuttered("Why Tier 2: ", "  │ ", m.meta.tier2Reasons, w) {
			rows = append(rows, m.theme.ErrBold.Render(l))
		}
	}
	return rows
}

func (m *ApprovalModal) renderDivider(w, offset, shown, total int) string {
	if total <= shown {
		return m.theme.Subtle.Render(strings.Repeat("─", w))
	}
	pos := fmt.Sprintf(" lines %d-%d/%d · ↑↓/PgUp/PgDn ", offset+1, offset+shown, total)
	rem := max(2, w-ansi.StringWidth(pos))
	return m.theme.Subtle.Render(strings.Repeat("─", rem/2)) + m.theme.Muted.Render(pos) + m.theme.Subtle.Render(strings.Repeat("─", rem-rem/2))
}

func (m *ApprovalModal) renderBody(w int) []string {
	req, card := m.pending.Request, m.pending.Request.Card
	var out []string
	addKV := func(label, val string, st lipgloss.Style) {
		if val == "" {
			return
		}
		for i, l := range wrapGuttered(label+": ", "  │ ", val, w) {
			if i == 0 {
				out = append(out, clampFrame(m.theme.Bold.Render(label+": ")+st.Render(strings.TrimPrefix(l, label+": ")), w))
			} else {
				out = append(out, st.Render(l))
			}
		}
	}

	act, sum := cardLine(card.Action, maxCardLine), cardLine(card.Summary, maxCardLine)
	if act != "" && sum != "" {
		act += " — " + sum
	}
	addKV("Action", fallback(act, sum), m.theme.Body)
	addKV("Reason", cardLine(req.Reason, maxCardLine), m.theme.Muted)

	if len(m.meta.targets) > 0 && (m.meta.tier == approval.Tier2 || len(m.meta.targets) > 1) {
		parts := make([]string, 0, min(len(m.meta.targets), 8)+1)
		for i, t := range m.meta.targets {
			if i == 8 {
				parts = append(parts, fmt.Sprintf("and %d more", len(m.meta.targets)-i))
				break
			}
			s := cardLine(t, maxCardLine)
			if m.meta.tier == approval.Tier2 && t == m.meta.salient {
				s += " (re-type)"
			}
			parts = append(parts, s)
		}
		addKV("Targets", strings.Join(parts, ", "), m.theme.Body)
	}

	if cmd := cardBlock(card.Command, maxCardBlock); cmd != "" {
		out = append(out, m.theme.Bold.Render("Command:"))
		for _, l := range strings.Split(cmd, "\n") {
			for _, wl := range wrapGuttered("  │ ", "  ↳ ", l, w) {
				out = append(out, m.theme.Body.Render(wl))
			}
		}
	}
	if len(card.Changes) > 0 {
		out = append(out, m.theme.Bold.Render("Changes:"))
		for i, ch := range card.Changes {
			out = append(out, m.renderChange(i+1, ch, w)...)
		}
	}
	if len(card.Effects) > 0 {
		if !m.effectsExpanded {
			out = append(out, m.theme.Muted.Render(fmt.Sprintf("▸ Effects (%d) — press Ctrl+E to expand", len(card.Effects))))
		} else {
			out = append(out, m.theme.Bold.Render(fmt.Sprintf("▾ Effects (%d) — press Ctrl+E to collapse", len(card.Effects))))
			for i, eff := range card.Effects {
				line := fallback(cardLine(eff.Setting, maxCardLine), "unknown.effect")
				if d := cardLine(eff.Detail, maxCardLine); d != "" {
					line += ": " + d
				}
				if t := cardLine(eff.Target, maxCardLine); t != "" {
					line += " (" + t + ")"
				}
				for _, wl := range wrapGuttered(fmt.Sprintf("  %d. ", i+1), "     │ ", line, w) {
					out = append(out, m.theme.Body.Render(wl))
				}
			}
		}
	}
	if advice := cardBlock(req.Advice, maxCardAdvice); advice != "" {
		out = append(out, m.theme.Muted.Render("Advisor note (model advice — untrusted):"))
		for _, l := range strings.Split(advice, "\n") {
			for _, wl := range wrapGuttered("  │ ", "  ↳ ", l, w) {
				out = append(out, m.theme.Muted.Render(wl))
			}
		}
	}
	scope := "Single-use approval"
	if d := formatCardDigest(req.GrantDigest); d != "" {
		scope += " · Binds: " + d
	}
	return append(out, m.theme.Muted.Render(clipDisplay(scope, w)))
}

func (m *ApprovalModal) renderChange(n int, ch approval.Change, w int) []string {
	var out []string
	kind, act, subj := cardLine(string(ch.Kind), maxCardLine), cardLine(ch.Action, maxCardLine), cardLine(ch.Subject, maxCardLine)
	if via := cardLine(ch.Via, maxCardLine); via != "" && subj != "" {
		subj = via + " -> " + subj
	}
	head := fallback(strings.TrimSpace(act+" "+subj), "change")
	if kind != "" {
		head = "[" + kind + "] " + head
	}
	st := m.theme.Body
	if ch.Stateful {
		head, st = head+" (STATEFUL)", m.theme.ErrBold
	}
	for _, wl := range wrapGuttered(fmt.Sprintf("  %d. ", n), "     │ ", head, w) {
		out = append(out, st.Render(wl))
	}
	before, after := cardLine(ch.Before, maxCardLine), cardLine(ch.After, maxCardLine)
	ba := ""
	if before != "" && after != "" {
		ba = before + " → " + after
	} else if before != "" {
		ba = "before: " + before
	} else if after != "" {
		ba = "after: " + after
	}
	if ba != "" {
		for _, wl := range wrapGuttered("     ", "     │ ", ba, w) {
			out = append(out, m.theme.Muted.Render(wl))
		}
	}
	if diff := cardBlock(ch.Diff, maxCardBlock); diff != "" {
		out = append(out, m.theme.Muted.Render("     diff:"))
		for _, l := range strings.Split(diff, "\n") {
			ds := m.theme.Body
			if strings.HasPrefix(l, "+") && !strings.HasPrefix(l, "+++") {
				ds = m.theme.OK
			} else if strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "---") {
				ds = m.theme.Err
			} else if strings.HasPrefix(l, "@@") {
				ds = m.theme.Accent
			}
			for _, wl := range wrapGuttered("     │ ", "     ↳ ", l, w) {
				out = append(out, ds.Render(wl))
			}
		}
	}
	return out
}

func (m *ApprovalModal) renderBottom(w int) []string {
	sep := m.theme.Subtle.Render(strings.Repeat("─", w))
	switch {
	case m.expired():
		return []string{sep, m.theme.ErrBold.Render(clipDisplay("EXPIRED — this request can no longer be approved.", w)), m.theme.Muted.Render(clipDisplay("Press r / n / Enter to dismiss · Esc / Ctrl+C cancels turn", w))}
	case m.blocked():
		return []string{sep, m.theme.ErrBold.Render(clipDisplay("CANNOT APPROVE — "+m.blockedReason(), w)), m.theme.Muted.Render(clipDisplay("Press r / n / Enter to reject · Esc closes", w))}
	case m.meta.tier == approval.Tier1:
		return []string{sep, m.theme.Accent.Render(clipDisplay("Press [a] to approve once · any other key rejects · Esc/Ctrl+C cancels turn", w))}
	case m.meta.salient == "":
		return []string{sep, m.theme.ErrBold.Render(clipDisplay("Approval disabled: no unambiguous target name is available to re-type.", w)), m.theme.Muted.Render(clipDisplay("Press r / n / Enter to reject · Esc / Ctrl+C cancels turn", w))}
	}
	rows := []string{sep}
	prompt := "Type to confirm: " + m.meta.salient
	if m.meta.otherTargets == 1 {
		prompt += " (+1 other target)"
	} else if m.meta.otherTargets > 1 {
		prompt += fmt.Sprintf(" (+%d other targets)", m.meta.otherTargets)
	}
	for _, l := range wrapGuttered("", "  ", prompt, w) {
		rows = append(rows, m.theme.ErrBold.Render(l))
	}
	fbText, fbStyle := "[does not match yet]", m.theme.Muted
	if m.input == m.meta.salient {
		fbText, fbStyle = "[matches]", m.theme.OK.Bold(true)
	}
	cleanIn := SafeLine(m.input)
	if budget := max(8, w-ansi.StringWidth(fbText)-6); ansi.StringWidth(cleanIn) > budget {
		rs := []rune(cleanIn)
		for len(rs) > 0 && ansi.StringWidth("…"+string(rs)) > budget {
			rs = rs[1:]
		}
		cleanIn = "…" + string(rs)
	}
	rows = append(rows, clampFrame(m.theme.Bold.Render("> "+cleanIn+"_")+"  "+fbStyle.Render(fbText), w))
	return append(rows, m.theme.Muted.Render(clipDisplay("Enter to confirm · Ctrl+R rejects action · Esc/Ctrl+C cancels turn", w)))
}

func (m *ApprovalModal) remainingBadge() (string, lipgloss.Style) {
	exp := m.pending.Request.ExpiresAt
	if exp.IsZero() {
		return "", m.theme.Muted
	}
	d := exp.Sub(m.nowFn()).Round(time.Second)
	if d <= 0 {
		return "EXPIRED", m.theme.ErrBold
	}
	if d <= 30*time.Second {
		return formatRemDuration(d) + " left", m.theme.WarnBold
	}
	return formatRemDuration(d) + " left", m.theme.Muted
}

func formatRemDuration(d time.Duration) string {
	if d = d.Round(time.Second); d >= time.Minute && d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}

func formatCardDigest(digest string) string {
	digest = strings.TrimSpace(digest)
	if digest == "" {
		return ""
	}
	for i := 0; i < len(digest); i++ {
		c := digest[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return "(not hex) " + cardIdent(digest, 16)
		}
	}
	if len(digest) > 32 {
		return digest[:12] + "..."
	}
	return digest
}
