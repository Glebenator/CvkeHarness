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
)

// DefaultInputGuard is the minimum time an approval modal must be rendered
// before keypresses are accepted, preventing type-ahead approval.
const DefaultInputGuard = 150 * time.Millisecond

const (
	// minReviewBodyLines is the smallest body viewport the approval modal
	// accepts approval with (the whole body when it is shorter).
	minReviewBodyLines = 5
	// minReviewWidth is the narrowest modal area, in cells, that can review
	// a card.
	minReviewWidth = 40
	// maxTopReasonLines caps the "Why Tier 2" rows in the fixed header.
	maxTopReasonLines = 2
)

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

// inspectCard derives the display metadata from the same approval helpers
// FormatCard uses, so the TUI and CLI cards cannot disagree.
func inspectCard(card approval.EffectCard) cardMeta {
	tier, salient, targets := approval.EffectiveTier(card), approval.SalientTarget(card), approval.Targets(card)
	others := 0
	for _, t := range targets {
		if t != salient {
			others++
		}
	}
	prod, suspicious := approval.ClassifyEnvironment(card.Target.Environment)
	meta := cardMeta{
		tier: tier, prod: prod, suspEnv: suspicious,
		salient: salient, targets: targets, otherTargets: others,
		reversibility: SafeLine(approval.ReversibilityText(card)),
	}
	if tier == approval.Tier2 {
		meta.tier2Reasons = strings.Join(approval.Tier2Reasons(card), ", ")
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
	// taintExpanded shows every taint source instead of the first few.
	taintExpanded bool
	// pasteRefused is set by a refused paste until the next key.
	pasteRefused      bool
	resolved          bool
	renderedAt        time.Time
	input             string
	scroll, lastBodyH int

	// tooSmall is set by View when the modal area cannot show the header, a
	// minReviewBodyLines viewport and the whole prompt; needW×needH is the
	// terminal size that would. chromeW/chromeH are the terminal cells
	// outside the modal area (set by Shell) so the size is the terminal's.
	tooSmall         bool
	needW, needH     int
	chromeW, chromeH int
	// seenLines tracks which body lines (in the seenLayout wrap) have been
	// on screen; seenAll latches once every line has been.
	seenLayout string
	seenLines  []bool
	unseen     int
	seenAll    bool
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

// setChrome tells the modal how many terminal columns and rows surround its
// area, so the "too small" banner can name the terminal size needed.
func (m *ApprovalModal) setChrome(w, h int) { m.chromeW, m.chromeH = max(0, w), max(0, h) }

// reviewed reports whether the operator has had the whole card on screen:
// always true at Tier 1, and at Tier 2 once every body line has been shown.
func (m *ApprovalModal) reviewed() bool { return m.meta.tier != approval.Tier2 || m.seenAll }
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

// collapsedTaintSources is how many taint sources a card lists before
// "+N more"; the [TAINTED BY] badge above already names the first.
const collapsedTaintSources = 3

func (m *ApprovalModal) Hints() []KeyHint {
	// "Esc cancel turn" comes right after the decision keys so a narrow
	// footer drops the scroll hints, not the way out.
	esc, nav := KeyHint{Key: "Esc", Label: "cancel turn"}, []KeyHint{{Key: "↑↓/PgUp/Dn", Label: "scroll"}, {Key: "Ctrl+E", Label: "effects"}}
	switch {
	case m.tooSmall:
		return []KeyHint{{Key: "Ctrl+R", Label: "reject"}, esc}
	case m.expired() || m.blocked():
		return []KeyHint{{Key: "r/Enter", Label: "dismiss"}, esc, nav[0]}
	case m.meta.tier == approval.Tier1:
		return append([]KeyHint{{Key: "a", Label: "approve once"}, {Key: "r/n", Label: "reject"}, esc}, nav...)
	case m.meta.salient == "":
		return append([]KeyHint{{Key: "r/n", Label: "reject"}, esc}, nav...)
	default:
		return append([]KeyHint{{Key: "Enter", Label: "confirm"}, {Key: "Ctrl+R", Label: "reject"}, esc}, nav...)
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
	if m.tooSmall {
		// The card cannot be reviewed at this size: nothing approves, but
		// rejecting and cancelling still work.
		switch ks {
		case "esc", "ctrl+c":
			return m.finish(approval.Decision{Outcome: approval.Cancelled, Note: "operator cancelled"}, approval.ErrOperatorCancelled)
		case "r", "n", "ctrl+r":
			if ks != "ctrl+r" && m.meta.tier == approval.Tier2 && m.meta.salient != "" && !m.expired() && !m.blocked() {
				// r and n are letters of the name being re-typed here.
				return m, false, nil
			}
			note := "terminal too small to review"
			if m.expired() {
				note = "request expired"
			} else if reason := m.blockedReason(); reason != "" {
				note = reason
			}
			return m.finish(approval.Decision{Outcome: approval.Rejected, Note: note}, nil)
		}
		return m, false, nil
	}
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
	case "ctrl+t":
		m.taintExpanded = !m.taintExpanded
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
	m.pasteRefused = false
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
		if k.Paste {
			// The name must be re-typed, not pasted; say so.
			m.pasteRefused = true
			return m, false, nil
		}
		for _, r := range k.Runes {
			if r >= 0x20 && r != 0x7f && len(m.input) < 128 {
				m.input += string(r)
			}
		}
	case tea.KeyEnter:
		if m.input == m.meta.salient && m.reviewed() {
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
	frameW, innerW := approvalFrame(maxWidth)
	top, body, nBottom := m.sections(innerW)
	if maxWidth < minReviewWidth || reviewHeight(len(top), len(body), nBottom) > maxHeight {
		// Too small to show the header, a body viewport and the whole
		// prompt: approval is disabled (handleKey) until it is enlarged.
		m.tooSmall = true
		needW := max(minReviewWidth, maxWidth)
		_, needInner := approvalFrame(needW)
		nt, nb, nn := m.sections(needInner)
		m.needW, m.needH = needW+m.chromeW, reviewHeight(len(nt), len(nb), nn)+m.chromeH
		return m.renderTooSmall(maxWidth, maxHeight)
	}
	if m.tooSmall {
		// Re-arm the input guard: the card has only just become reviewable.
		m.tooSmall, m.renderedAt = false, m.nowFn()
	}

	bodyH := maxHeight - 2 - len(top) - nBottom - 1
	maxScroll := max(0, len(body)-bodyH)
	if m.scrollToEnd {
		m.scroll = maxScroll
	}
	m.scroll, m.lastBodyH = min(max(0, m.scroll), maxScroll), bodyH
	vis := body[m.scroll:min(len(body), m.scroll+bodyH)]
	m.markSeen(fmt.Sprintf("%d/%t/%t/%d", innerW, m.effectsExpanded, m.taintExpanded, len(body)), len(body), m.scroll, len(vis))

	rows := append(append(append(top, m.renderDivider(innerW, m.scroll, len(vis), len(body))), vis...), m.renderBottom(innerW)...)
	border := m.theme.Tier1ModalBorder
	if m.meta.tier == approval.Tier2 {
		border = m.theme.Tier2ModalBorder
	}
	return clampFrame(border.Width(frameW).Render(strings.Join(rows, "\n")), maxWidth)
}

// approvalFrame returns the modal frame width (border excluded) and the
// usable inner width for a modal area maxWidth cells wide.
func approvalFrame(maxWidth int) (frameW, innerW int) {
	frameW = min(max(24, maxWidth-2), 92)
	if frameW+2 > maxWidth {
		frameW = max(1, maxWidth-2)
	}
	return frameW, max(16, frameW-2)
}

// reviewHeight is the modal height (borders included) needed to show the
// fixed header, the divider, a minReviewBodyLines viewport (or the whole
// body when shorter) and the complete prompt.
func reviewHeight(top, body, bottom int) int {
	return 2 + top + 1 + min(minReviewBodyLines, body) + bottom
}

// sections renders the fixed header, the scrollable body (header fields too
// long for the header first) and the prompt's line count at width w.
func (m *ApprovalModal) sections(w int) (top, body []string, nBottom int) {
	top, overflow := m.renderTop(w)
	return top, append(overflow, m.renderBody(w)...), len(m.renderBottom(w))
}

// markSeen records which body lines have been on screen. Approval at Tier 2
// requires every line to have been shown at least once; a re-wrap (resize,
// effects toggle) restarts the count unless the whole card was already seen.
func (m *ApprovalModal) markSeen(layout string, total, from, shown int) {
	if layout != m.seenLayout {
		m.seenLayout = layout
		if !m.seenAll {
			m.seenLines = make([]bool, total)
		}
	}
	if m.seenAll {
		return
	}
	for i := from; i < from+shown && i < len(m.seenLines); i++ {
		m.seenLines[i] = true
	}
	m.unseen = 0
	for _, ok := range m.seenLines {
		if !ok {
			m.unseen++
		}
	}
	m.seenAll = m.unseen == 0
}

func (m *ApprovalModal) renderTooSmall(maxWidth, maxHeight int) string {
	msg := fmt.Sprintf("Terminal too small to review this action — enlarge it (need at least %d×%d)", m.needW, m.needH)
	hint := "Approval disabled · Ctrl+R rejects · Esc cancels turn"
	bordered := maxHeight >= 3 && maxWidth >= 8
	w, h := maxWidth, maxHeight
	if bordered {
		w, h = maxWidth-4, maxHeight-2
	}
	var rows []string
	for _, l := range wrapPlain(msg, w) {
		rows = append(rows, m.theme.ErrBold.Render(l))
	}
	for _, l := range wrapPlain(hint, w) {
		rows = append(rows, m.theme.Muted.Render(l))
	}
	rows = rows[:min(len(rows), h)]
	if !bordered {
		return clampFrame(strings.Join(rows, "\n"), maxWidth)
	}
	border := m.theme.Tier1ModalBorder
	if m.meta.tier == approval.Tier2 {
		border = m.theme.Tier2ModalBorder
	}
	return clampFrame(border.Width(maxWidth-2).Render(strings.Join(rows, "\n")), maxWidth)
}

// renderTop renders the fixed (unscrollable) header. Every part is bounded:
// a field too long for its row is clipped there and shown in full at the
// top of the body (overflow), and the taint provenance takes at most two
// rows (first source, "+N more", and the warning).
func (m *ApprovalModal) renderTop(w int) (rows, overflow []string) {
	card := m.pending.Request.Card
	hdr := m.theme.Accent.Render("APPROVAL REQUIRED — Approve once (Tier 1)")
	if m.meta.tier == approval.Tier2 {
		hdr = m.theme.BadgeAlert.Render("!! HIGH-RISK — Type the name to confirm (Tier 2) !!")
	}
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
		first := fallback(cardIdent(card.Taint[0].Label, maxCardLine), "untrusted input")
		suffix := "]"
		if n := len(card.Taint) - 1; n > 0 {
			suffix = fmt.Sprintf(" (+%d more)]", n)
		}
		first = clipDisplay(first, max(4, w-ansi.StringWidth("[TAINTED BY: "+suffix)))
		rows = append(rows, m.theme.BadgeTainted.Render(clipDisplay("[TAINTED BY: "+first+suffix, w)))
		rows = append(rows, m.theme.Warn.Render(clipDisplay("this session has read untrusted content; check the request carefully", w)))
	}

	ver := "unverified"
	if card.Target.Verified {
		ver = "VERIFIED"
	}
	targetVal := fmt.Sprintf("%s · %s (%s)", fallback(cardIdent(card.Target.Host, maxCardLine), "unknown host"), fallback(cardIdent(card.Target.Environment, maxCardLine), "unknown env"), ver)
	if card.Target.Local {
		targetVal = SafeLine(approval.LocalTargetText(card.Target))
	}
	badge := ""
	if m.meta.prod {
		badge = " " + m.theme.BadgeAlert.Render("[PROD]")
	} else if m.meta.suspEnv {
		badge = " " + m.theme.ErrBold.Render("[SUSPICIOUS ENV]")
	}
	if ansi.StringWidth("Target: "+targetVal+badge) > w {
		overflow = append(overflow, m.wrapKV("Target", targetVal+badge, m.theme.Body, w)...)
	}
	rows = append(rows, clipStyled(m.theme.Bold.Render("Target: ")+targetVal+badge, w))

	revStyle := m.theme.Body
	if card.Reversibility == approval.Irreversible || card.Reversibility == approval.ReversibilityUnknown {
		revStyle = m.theme.ErrBold
	} else if card.Reversibility == approval.Recoverable {
		revStyle = m.theme.OK
	}
	if ansi.StringWidth("Reversibility: "+m.meta.reversibility) > w {
		overflow = append(overflow, m.wrapKV("Reversibility", m.meta.reversibility, revStyle, w)...)
	}
	rows = append(rows, clipStyled(m.theme.Bold.Render("Reversibility: ")+revStyle.Render(m.meta.reversibility), w))

	if m.meta.tier == approval.Tier2 && m.meta.tier2Reasons != "" {
		why := wrapGuttered("Why Tier 2: ", "  │ ", m.meta.tier2Reasons, w)
		if len(why) > maxTopReasonLines {
			overflow = append(overflow, m.wrapKV("Why Tier 2", m.meta.tier2Reasons, m.theme.ErrBold, w)...)
			why = why[:maxTopReasonLines]
			why[len(why)-1] = clipDisplay(why[len(why)-1]+" (all listed below)", w)
		}
		for _, l := range why {
			rows = append(rows, m.theme.ErrBold.Render(l))
		}
	}
	return rows, overflow
}

// clipStyled clips a styled row to w cells with an ellipsis.
func clipStyled(s string, w int) string {
	if ansi.StringWidth(s) <= w {
		return s
	}
	return ansi.Truncate(s, w, "…")
}

func (m *ApprovalModal) wrapKV(label, val string, st lipgloss.Style, w int) []string {
	var out []string
	for i, l := range wrapGuttered(label+": ", "  │ ", val, w) {
		if i == 0 {
			out = append(out, clampFrame(m.theme.Bold.Render(label+": ")+st.Render(strings.TrimPrefix(l, label+": ")), w))
		} else {
			out = append(out, st.Render(l))
		}
	}
	return out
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
		if val != "" {
			out = append(out, m.wrapKV(label, val, st, w)...)
		}
	}

	addKV("Action", m.actionText(), m.theme.Body)
	addKV("Reason", cardLine(req.Reason, maxCardLine), m.theme.Muted)

	if n := len(m.meta.targets); n > 0 && (m.meta.tier == approval.Tier2 || n > 1) {
		// Every target, highest risk first (approval.Targets order).
		head := fmt.Sprintf("Targets (%d, highest risk first):", n)
		if n == 1 {
			head = "Target:"
		}
		out = append(out, m.theme.Bold.Render(clipDisplay(head, w)))
		for i, t := range m.meta.targets {
			s := cardLine(t, maxCardLine)
			if m.meta.tier == approval.Tier2 && t == m.meta.salient {
				s += " (re-type)"
			}
			for _, wl := range wrapGuttered(fmt.Sprintf("  %d. ", i+1), "     │ ", s, w) {
				out = append(out, m.theme.Body.Render(wl))
			}
		}
	}
	if card.Tainted() {
		out = append(out, m.theme.BadgeTainted.Render(clipDisplay(fmt.Sprintf("Tainted by (%d):", len(card.Taint)), w)))
		shown := card.Taint
		if !m.taintExpanded && len(shown) > collapsedTaintSources+1 {
			shown = shown[:collapsedTaintSources]
		}
		for i, src := range shown {
			label := fallback(cardIdent(src.Label, maxCardLine), "untrusted input")
			for _, wl := range wrapGuttered(fmt.Sprintf("  %d. ", i+1), "     │ ", label, w) {
				out = append(out, m.theme.Warn.Render(wl))
			}
		}
		if more := len(card.Taint) - len(shown); more > 0 {
			out = append(out, m.theme.Muted.Render(clipDisplay(fmt.Sprintf("  +%d more (press Ctrl+T to expand)", more), w)))
		} else if len(card.Taint) > collapsedTaintSources+1 {
			out = append(out, m.theme.Muted.Render(clipDisplay("  (press Ctrl+T to collapse)", w)))
		}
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

// renderBottom renders the prompt. It always restates the action being
// approved next to the confirmation, and its key help wraps rather than
// clips so "Esc cancels turn" stays readable at narrow widths.
func (m *ApprovalModal) renderBottom(w int) []string {
	rows := []string{m.theme.Subtle.Render(strings.Repeat("─", w))}
	add := func(st lipgloss.Style, text string) {
		for _, l := range wrapPlain(text, w) {
			rows = append(rows, st.Render(l))
		}
	}
	switch {
	case m.expired():
		rows = append(rows, m.theme.ErrBold.Render(clipDisplay("EXPIRED — this request can no longer be approved.", w)))
		add(m.theme.Muted, "r / n / Enter dismisses · Esc cancels turn")
		return rows
	case m.blocked():
		rows = append(rows, m.theme.ErrBold.Render(clipDisplay("CANNOT APPROVE — "+m.blockedReason(), w)))
		add(m.theme.Muted, "r / n / Enter rejects · Esc closes")
		return rows
	}
	if act := m.actionText(); act != "" {
		rows = append(rows, clipStyled(m.theme.Bold.Render("Action: ")+m.theme.Body.Render(act), w))
	}
	switch {
	case m.meta.tier == approval.Tier1:
		add(m.theme.Accent, "Press [a] to approve once · any other key rejects · Esc cancels turn")
		return rows
	case m.meta.salient == "":
		rows = append(rows, m.theme.ErrBold.Render(clipDisplay("Approval disabled: no unambiguous target name is available to re-type.", w)))
		add(m.theme.Muted, "r / n / Enter rejects · Esc cancels turn")
		return rows
	}
	prompt := "Type to confirm: " + m.meta.salient
	if m.meta.otherTargets == 1 {
		prompt += " (+1 other target — scroll to review)"
	} else if m.meta.otherTargets > 1 {
		prompt += fmt.Sprintf(" (+%d other targets — scroll to review)", m.meta.otherTargets)
	}
	for _, l := range wrapGuttered("", "  ", prompt, w) {
		rows = append(rows, m.theme.ErrBold.Render(l))
	}
	fbText, fbStyle := "[does not match yet]", m.theme.Muted
	switch {
	case m.pasteRefused:
		fbText, fbStyle = "Pasting is disabled here — type the name.", m.theme.WarnBold
	case m.input == m.meta.salient:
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
	// The help line changes as the card is reviewed; it is padded to its
	// tallest variant so the prompt's height (which View reserves before
	// knowing the review state) never grows.
	ready, unseenHelp, scrollHelp := "Enter confirms · Ctrl+R rejects · Esc cancels turn",
		fmt.Sprintf("%d line(s) not shown yet — scroll over them to confirm · Ctrl+R rejects", max(m.unseen, len(m.seenLines), 100)),
		"Scroll to the end to enable confirmation · Ctrl+R rejects"
	height := max(len(wrapPlain(ready, w)), len(wrapPlain(unseenHelp, w)), len(wrapPlain(scrollHelp, w)))
	start := len(rows)
	switch {
	case m.reviewed():
		add(m.theme.Muted, ready)
	case m.scroll+m.lastBodyH >= len(m.seenLines) && m.unseen > 0:
		add(m.theme.WarnBold, fmt.Sprintf("%d line(s) not shown yet — scroll over them to confirm · Ctrl+R rejects", m.unseen))
	default:
		add(m.theme.WarnBold, scrollHelp)
	}
	for len(rows)-start < height {
		rows = append(rows, "")
	}
	return rows
}

// actionText is the card's action and summary on one sanitised line.
func (m *ApprovalModal) actionText() string {
	card := m.pending.Request.Card
	act, sum := cardLine(card.Action, maxCardLine), cardLine(card.Summary, maxCardLine)
	if act != "" && sum != "" {
		return act + " — " + sum
	}
	return fallback(act, sum)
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
