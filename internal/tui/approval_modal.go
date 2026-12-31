// Renders and handles keyboard interaction for Tier 1 and Tier 2 Effect Card approval modals.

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

const DefaultInputGuard = 150 * time.Millisecond

const (
	minReviewBodyLines    = 5
	minReviewWidth        = 40
	maxTopReasonLines     = 2
	collapsedTaintSources = 3
	cardLabelWidth        = 15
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

type ApprovalModal struct {
	seq                                    uint64
	pending                                PendingApproval
	meta                                   cardMeta
	theme                                  Theme
	nowFn                                  func() time.Time
	guard                                  time.Duration
	onResolve                              func(approval.Decision, error) tea.Cmd
	rendered, effectsExpanded, scrollToEnd bool
	taintExpanded                          bool
	pasteRefused                           bool
	resolved                               bool
	renderedAt                             time.Time
	input                                  string
	scroll, lastBodyH                      int

	tooSmall         bool
	needW, needH     int
	chromeW, chromeH int
	seenLayout       string
	seenLines        []bool
	unseen           int
	seenAll          bool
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
		return "High-risk action · type the name to confirm"
	}
	return "Approval needed · approve once"
}
func (m *ApprovalModal) Seq() uint64       { return m.seq }
func (m *ApprovalModal) RequestID() string { return m.pending.ID }
func (m *ApprovalModal) Init() tea.Cmd     { return m.tickCmd() }
func (m *ApprovalModal) inputReady() bool {
	return m.rendered && m.nowFn().Sub(m.renderedAt) >= m.guard
}

func (m *ApprovalModal) setChrome(w, h int) { m.chromeW, m.chromeH = max(0, w), max(0, h) }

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

func (m *ApprovalModal) Hints() []KeyHint {
	esc := KeyHint{Key: "Esc", Label: "Cancel turn"}
	scroll := []KeyHint{{Key: "↑↓", Label: "Scroll"}, {Key: "Ctrl+U/D", Label: "Page"}}
	switch {
	case m.tooSmall:
		return []KeyHint{{Key: "Ctrl+R", Label: "Reject"}, esc}
	case m.expired() || m.blocked():
		return append([]KeyHint{{Key: "r", Label: "Dismiss"}, esc}, scroll...)
	case m.meta.tier == approval.Tier1:
		return []KeyHint{{Key: "a", Label: "Approve once"}, {Key: "r", Label: "Reject"}, esc, {Key: "↑↓", Label: "Scroll"}, {Key: "Ctrl+E", Label: "Effects"}}
	case m.meta.salient == "":
		return append(append([]KeyHint{{Key: "r", Label: "Reject"}, esc}, scroll...), KeyHint{Key: "Ctrl+E", Label: "Effects"})
	default:
		return append(append([]KeyHint{{Key: "Enter", Label: "Confirm"}, {Key: "Ctrl+R", Label: "Reject"}, esc}, scroll...), KeyHint{Key: "Ctrl+E", Label: "Effects"})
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
		switch ks {
		case "esc", "ctrl+c":
			return m.finish(approval.Decision{Outcome: approval.Cancelled, Note: "operator cancelled"}, approval.ErrOperatorCancelled)
		case "r", "n", "ctrl+r":
			if ks != "ctrl+r" && m.meta.tier == approval.Tier2 && m.meta.salient != "" && !m.expired() && !m.blocked() {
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
	half := max(1, m.lastBodyH/2)
	switch ks {
	case "up":
		m.scroll, m.scrollToEnd = max(0, m.scroll-1), false
		return m, false, nil
	case "down":
		m.scroll, m.scrollToEnd = m.scroll+1, false
		return m, false, nil
	case "ctrl+u", "pgup":
		m.scroll, m.scrollToEnd = max(0, m.scroll-half), false
		return m, false, nil
	case "ctrl+d", "pgdown":
		m.scroll, m.scrollToEnd = m.scroll+half, false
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
		if ks == " " {
			m.scroll, m.scrollToEnd = m.scroll+half, false
			return m, false, nil
		}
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
	case tea.KeyCtrlW:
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

type modalRow struct {
	spans []cellSpan
	bg    lipgloss.TerminalColor
}

func plainModalRow(spans []cellSpan) modalRow { return modalRow{spans: spans} }

func approvalFrame(maxWidth int) (frameW, innerW int) {
	frameW = min(max(24, maxWidth-2), 92)
	if frameW+2 > maxWidth {
		frameW = max(1, maxWidth-2)
	}
	return frameW, max(16, frameW-4)
}

func reviewHeight(top, body, bottom int) int {
	return 2 + top + 1 + min(minReviewBodyLines, body) + bottom
}

func (m *ApprovalModal) View(maxWidth, maxHeight int) string {
	if !m.rendered {
		m.rendered, m.renderedAt = true, m.nowFn()
	}
	if maxWidth <= 0 || maxHeight <= 0 {
		return ""
	}
	th := m.theme
	isTier2 := m.meta.tier == approval.Tier2
	borderKind := boxRounded
	borderSt := th.BorderControl
	if isTier2 {
		borderKind = boxDouble
		borderSt = th.Err
	}

	_, innerW := approvalFrame(maxWidth)
	top, body, nBottom := m.sections(innerW)
	if maxWidth < minReviewWidth || reviewHeight(len(top), len(body), nBottom) > maxHeight {
		m.tooSmall = true
		needW := max(minReviewWidth, maxWidth)
		_, needInner := approvalFrame(needW)
		nt, nb, nn := m.sections(needInner)
		m.needW, m.needH = needW+m.chromeW, reviewHeight(len(nt), len(nb), nn)+m.chromeH
		return m.renderTooSmall(maxWidth, maxHeight, borderKind, borderSt)
	}
	if m.tooSmall {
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

	// Recompute bottom after markSeen so reviewed/unseen status is fresh on this frame.
	bottom := m.renderBottom(innerW)

	divider := plainModalRow(m.renderDivider(innerW, m.scroll, len(vis), len(body)))
	allModalRows := make([]modalRow, 0, len(top)+1+len(vis)+len(bottom))
	allModalRows = append(allModalRows, top...)
	allModalRows = append(allModalRows, divider)
	for _, r := range vis {
		allModalRows = append(allModalRows, plainModalRow(r))
	}
	for _, r := range bottom {
		allModalRows = append(allModalRows, plainModalRow(r))
	}

	cardRows := make([][]cellSpan, len(allModalRows))
	for i, mr := range allModalRows {
		if mr.bg != nil && !th.Plain {
			bgSt := th.Renderer.NewStyle().Background(mr.bg)
			filled := fillRowSpans(th, mr.spans, innerW, mr.bg)
			row := make([]cellSpan, 0, len(filled)+2)
			row = append(row, spanBg(" ", bgSt))
			row = append(row, filled...)
			row = append(row, spanBg(" ", bgSt))
			cardRows[i] = row
		} else {
			padded := padSpans(mr.spans, innerW, lipgloss.Style{}, false)
			row := make([]cellSpan, 0, len(padded)+2)
			row = append(row, spanPlain(" "))
			row = append(row, padded...)
			row = append(row, spanPlain(" "))
			cardRows[i] = row
		}
	}

	box := renderSpanBox(th, cardRows, innerW+2, borderKind, borderSt, 0, 0, nil)
	lines := make([]string, len(box))
	for i, r := range box {
		lines[i] = clampFrame(renderSpans(th, clampSpans(r, maxWidth)), maxWidth)
	}
	return strings.Join(lines, "\n")
}

func (m *ApprovalModal) sections(w int) (top []modalRow, body [][]cellSpan, nBottom int) {
	top, overflow := m.renderTop(w)
	body = append(overflow, m.renderBody(w)...)
	return top, body, len(m.renderBottom(w))
}

func (m *ApprovalModal) markSeen(layout string, total, from, shown int) {
	if m.meta.tier != approval.Tier2 {
		m.seenAll = true
		return
	}
	if layout != m.seenLayout {
		m.seenLayout = layout
		if !m.seenAll {
			m.seenLines = make([]bool, total)
		}
	}
	if m.seenAll {
		return
	}
	if m.seenLines == nil {
		m.seenLines = make([]bool, total)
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

func (m *ApprovalModal) renderTooSmall(maxWidth, maxHeight int, borderKind boxBorderKind, borderSt lipgloss.Style) string {
	th := m.theme
	msg := fmt.Sprintf("Terminal too small to review this action. Enlarge it to at least %d×%d.", m.needW, m.needH)
	hint := "Approval is off · Ctrl+R rejects · Esc cancels the turn"
	bordered := maxHeight >= 3 && maxWidth >= 8
	bw, bh := maxWidth, maxHeight
	if bordered {
		bw, bh = maxWidth-4, maxHeight-2
	}
	var rows [][]cellSpan
	for _, l := range wrapPlain(msg, max(1, bw)) {
		rows = append(rows, []cellSpan{span(l, th.ErrBold)})
	}
	for _, l := range wrapPlain(hint, max(1, bw)) {
		rows = append(rows, []cellSpan{span(l, th.Muted)})
	}
	if len(rows) > max(0, bh) {
		rows = rows[:max(0, bh)]
	}
	if !bordered {
		lines := make([]string, len(rows))
		for i, r := range rows {
			lines[i] = clampFrame(renderSpans(th, clampSpans(r, maxWidth)), maxWidth)
		}
		return strings.Join(lines, "\n")
	}
	box := renderSpanBox(th, rows, bw, borderKind, borderSt, 1, 0, nil)
	lines := make([]string, len(box))
	for i, r := range box {
		lines[i] = clampFrame(renderSpans(th, clampSpans(r, maxWidth)), maxWidth)
	}
	return strings.Join(lines, "\n")
}

func listSpans(th Theme, prefix, text string, st lipgloss.Style, w int) [][]cellSpan {
	ind := strings.Repeat(" ", ansi.StringWidth(prefix))
	wrapped := wrapPlain(text, max(8, w-ansi.StringWidth(prefix)))
	out := make([][]cellSpan, len(wrapped))
	for i, l := range wrapped {
		p := ind
		if i == 0 {
			p = prefix
		}
		out[i] = []cellSpan{span(p, th.Muted), span(l, st)}
	}
	return out
}

func (m *ApprovalModal) renderTop(w int) (rows []modalRow, overflow [][]cellSpan) {
	th := m.theme
	card := m.pending.Request.Card
	isTier2 := m.meta.tier == approval.Tier2
	kv := func(label, val string, st lipgloss.Style) [][]cellSpan {
		return kvSpans(th, "", label, cardLabelWidth, val, st, w, kvOpts{})
	}

	var remRight []cellSpan
	if remText, remStyle := m.remainingBadge(); remText != "" {
		remRight = []cellSpan{span(remText, remStyle)}
	}
	var hdrLeft []cellSpan
	hdrBg := th.Surface
	if isTier2 {
		hdrBg = th.ErrSubtle
		mark := "▲ "
		if th.Plain {
			mark = "warning: "
		}
		hdrLeft = []cellSpan{span(mark, th.ErrBold), span("High-risk action", th.Bold), span(" · type the name to confirm", th.Body)}
	} else {
		hdrLeft = []cellSpan{span("Approval needed", th.Bold), span(" · approve once", th.Muted)}
	}
	rows = append(rows, modalRow{spans: lrSpans(hdrLeft, remRight, w), bg: hdrBg})

	if card.Tainted() {
		first := fallback(cardIdent(card.Taint[0].Label, maxCardLine), "untrusted input")
		more := ""
		if n := len(card.Taint) - 1; n > 0 {
			more = fmt.Sprintf(" (+%d more)", n)
		}
		prefix := "▲ Tainted by "
		if th.Plain {
			prefix = "Tainted by "
		}
		first = clipDisplay(first, max(4, w-ansi.StringWidth(prefix+more)-2))
		rows = append(rows, plainModalRow([]cellSpan{chipSpan(th, prefix+first+more, chipWarn)}))
		rows = append(rows, plainModalRow([]cellSpan{span(clipDisplay("This session has read untrusted content. Check the request carefully.", w), th.Warn)}))
	}

	var targetVal string
	if card.Target.Local {
		targetVal = SafeLine(approval.LocalTargetText(card.Target))
	} else {
		host := fallback(cardIdent(card.Target.Host, maxCardLine), "unknown host")
		env := cardIdent(card.Target.Environment, maxCardLine)
		switch {
		case m.meta.prod && card.Target.Verified:
			targetVal = host + " (verified)"
		case m.meta.prod:
			targetVal = host + " (unverified)"
		case env != "" && card.Target.Verified:
			targetVal = fmt.Sprintf("%s · %s (verified)", host, capFirst(env))
		case env != "":
			targetVal = fmt.Sprintf("%s · %s (unverified)", host, env)
		case card.Target.Verified:
			targetVal = host + " (verified)"
		default:
			targetVal = host
		}
	}
	var badge cellSpan
	hasBadge := false
	if m.meta.prod {
		badge, hasBadge = chipSpan(th, "Production", chipDanger), true
	} else if m.meta.suspEnv {
		badge, hasBadge = chipSpan(th, "Suspicious environment label", chipDanger), true
	}
	targetSpans := []cellSpan{span(padTo("Target", cardLabelWidth), th.Muted), span(targetVal, th.Body)}
	if hasBadge {
		targetSpans = append(targetSpans, spanPlain("  "), badge)
	}
	if spansWidth(targetSpans) > w {
		full := targetVal
		if hasBadge {
			full += " " + strings.TrimSpace(badge.text)
		}
		overflow = append(overflow, kv("Target", full, th.Body)...)
		rows = append(rows, plainModalRow(clipSpans(targetSpans, w)))
	} else {
		rows = append(rows, plainModalRow(targetSpans))
	}

	revStyle := th.Body
	if card.Reversibility == approval.Irreversible || (card.Reversibility == approval.ReversibilityUnknown && isTier2) {
		revStyle = th.ErrBold
	} else if card.Reversibility == approval.ReversibilityUnknown {
		revStyle = th.Warn
	} else if card.Reversibility == approval.Recoverable {
		revStyle = th.OK
	}
	revText := fallback(m.meta.reversibility, "Reversible")
	revRows := kv("Reversibility", revText, revStyle)
	if len(revRows) > 1 {
		overflow = append(overflow, revRows...)
		rows = append(rows, plainModalRow(clipSpans([]cellSpan{span(padTo("Reversibility", cardLabelWidth), th.Muted), span(revText, revStyle)}, w)))
	} else {
		rows = append(rows, plainModalRow(revRows[0]))
	}

	if isTier2 && m.meta.tier2Reasons != "" {
		why := kv("Why high-risk", m.meta.tier2Reasons, th.ErrBold)
		if len(why) > maxTopReasonLines {
			overflow = append(overflow, why...)
			why = why[:maxTopReasonLines]
			last := why[len(why)-1]
			why[len(why)-1] = clipSpans(append(append([]cellSpan(nil), last...), span(" (full list below)", th.Muted)), w)
		}
		for _, r := range why {
			rows = append(rows, plainModalRow(r))
		}
	}
	return rows, overflow
}

func (m *ApprovalModal) renderDivider(w, offset, shown, total int) []cellSpan {
	th := m.theme
	h := "─"
	if th.Plain {
		h = "-"
	}
	if total <= shown {
		return []cellSpan{span(strings.Repeat(h, w), th.Border)}
	}
	pos := fmt.Sprintf(" lines %d-%d/%d · ↑↓ / Ctrl+U·D ", offset+1, offset+shown, total)
	rem := max(2, w-ansi.StringWidth(pos))
	leftDash := rem / 2
	return []cellSpan{
		span(strings.Repeat(h, leftDash), th.Border),
		span(pos, th.Muted),
		span(strings.Repeat(h, rem-leftDash), th.Border),
	}
}

func (m *ApprovalModal) renderBody(w int) [][]cellSpan {
	th := m.theme
	req, card := m.pending.Request, m.pending.Request.Card
	isTier2 := m.meta.tier == approval.Tier2
	var out [][]cellSpan

	kv := func(label, val string, st lipgloss.Style) {
		if val != "" {
			out = append(out, kvSpans(th, "", label, cardLabelWidth, val, st, w, kvOpts{})...)
		}
	}
	head := func(text string) {
		out = append(out, []cellSpan{span(text, th.MutedBold)})
	}

	if !isTier2 || m.expired() || m.blocked() {
		kv("Action", m.actionText(), th.Body)
	}
	kv("Reason", cardLine(req.Reason, maxCardLine), th.Muted)

	if n := len(m.meta.targets); n > 1 || (isTier2 && n == 1 && m.meta.targets[0] != m.meta.salient) {
		out = append(out, nil)
		hdr := fmt.Sprintf("Targets (%d, highest risk first)", n)
		if n == 1 {
			hdr = "Target"
		}
		head(hdr)
		for i, t := range m.meta.targets {
			s := cardLine(t, maxCardLine)
			if isTier2 && t == m.meta.salient {
				s += " (re-type)"
			}
			out = append(out, listSpans(th, fmt.Sprintf("  %d. ", i+1), s, th.Body, w)...)
		}
	}

	if card.Tainted() {
		out = append(out, nil)
		head(fmt.Sprintf("Tainted by (%d)", len(card.Taint)))
		shown := card.Taint
		if !m.taintExpanded && len(shown) > collapsedTaintSources+1 {
			shown = shown[:collapsedTaintSources]
		}
		for i, src := range shown {
			label := fallback(cardIdent(src.Label, maxCardLine), "untrusted input")
			out = append(out, listSpans(th, fmt.Sprintf("  %d. ", i+1), label, th.Warn, w)...)
		}
		if more := len(card.Taint) - len(shown); more > 0 {
			out = append(out, []cellSpan{span(clipDisplay(fmt.Sprintf("  +%d more · Ctrl+T to expand", more), w), th.Muted)})
		} else if len(card.Taint) > collapsedTaintSources+1 {
			out = append(out, []cellSpan{span(clipDisplay("  Ctrl+T to collapse", w), th.Muted)})
		}
	}

	if cmd := cardBlock(card.Command, maxCardBlock); cmd != "" {
		out = append(out, nil)
		head("Command")
		for _, cl := range strings.Split(cmd, "\n") {
			for i, l := range wrapPlain(cl, max(8, w-5)) {
				if th.Plain {
					p := "    "
					if i == 0 {
						p = "  $ "
					}
					out = append(out, []cellSpan{span(p, th.Muted), span(l, th.Body)})
				} else {
					p := "   "
					if i == 0 {
						p = " $ "
					}
					filled := fillRowSpans(th, []cellSpan{spanBg(p, th.CodeAccent), spanBg(l, th.Code)}, max(8, w-2), th.Sunken)
					out = append(out, append([]cellSpan{spanPlain("  ")}, filled...))
				}
			}
		}
	}

	if len(card.Changes) > 0 {
		out = append(out, nil)
		head("Changes")
		for i, ch := range card.Changes {
			out = append(out, m.renderChange(i+1, ch, w)...)
		}
	}

	if len(card.Effects) > 0 {
		out = append(out, nil)
		if !m.effectsExpanded {
			out = append(out, []cellSpan{
				span("▸ ", th.Muted),
				span(fmt.Sprintf("Effects (%d)", len(card.Effects)), th.MutedBold),
				span(" · Ctrl+E to expand", th.Muted),
			})
		} else {
			out = append(out, []cellSpan{
				span("▾ ", th.Muted),
				span(fmt.Sprintf("Effects (%d)", len(card.Effects)), th.MutedBold),
				span(" · Ctrl+E to collapse", th.Muted),
			})
			for i, eff := range card.Effects {
				line := fallback(cardLine(eff.Setting, maxCardLine), "unknown.effect")
				if d := cardLine(eff.Detail, maxCardLine); d != "" {
					line += ": " + d
				}
				if t := cardLine(eff.Target, maxCardLine); t != "" {
					line += " (" + t + ")"
				}
				out = append(out, listSpans(th, fmt.Sprintf("  %d. ", i+1), line, th.Body, w)...)
			}
		}
	}

	if advice := cardBlock(req.Advice, maxCardAdvice); advice != "" {
		out = append(out, nil)
		if strings.HasPrefix(advice, "Reviewer: ") || advice == "Reviewer gave no verdict" {
			head("Reviewer note (model advice, untrusted)")
		} else {
			head("Advisor note (model advice, untrusted)")
		}
		bar := "  │ "
		if th.Plain {
			bar = "  | "
		}
		for _, al := range strings.Split(advice, "\n") {
			for _, l := range wrapPlain(al, max(8, w-4)) {
				out = append(out, []cellSpan{span(bar, th.Muted), span(l, th.Muted)})
			}
		}
	}

	out = append(out, nil)
	scope := "Single-use approval"
	if d := formatCardDigest(req.GrantDigest); d != "" {
		scope += " · binds " + d
	}
	out = append(out, []cellSpan{span(clipDisplay(scope, w), th.Muted)})
	return out
}

func (m *ApprovalModal) renderChange(n int, ch approval.Change, w int) [][]cellSpan {
	th := m.theme
	var out [][]cellSpan
	kind, act, subj := cardLine(string(ch.Kind), maxCardLine), cardLine(ch.Action, maxCardLine), cardLine(ch.Subject, maxCardLine)
	if via := cardLine(ch.Via, maxCardLine); via != "" && subj != "" {
		subj += " via " + via
	}
	what := fallback(joinNonEmpty(" ", act, kind, subj), "change")
	rowW := w
	if ch.Stateful {
		rowW = max(12, w-12)
	}
	rowsC := listSpans(th, fmt.Sprintf("  %d. ", n), what, th.Body, rowW)
	if ch.Stateful && len(rowsC) > 0 {
		rowsC[0] = append(rowsC[0], spanPlain("  "), chipSpan(th, "Stateful", chipDanger))
	}
	out = append(out, rowsC...)

	before, after := cardLine(ch.Before, maxCardLine), cardLine(ch.After, maxCardLine)
	ba := ""
	switch {
	case before != "" && after != "":
		ba = before + " → " + after
	case before != "":
		ba = "before: " + before
	case after != "":
		ba = "after: " + after
	}
	if ba != "" {
		out = append(out, wrapSpanRows("     ", th.Muted, ba, w)...)
	}

	if diff := cardBlock(ch.Diff, maxCardBlock); diff != "" {
		dw := max(8, w-5)
		for _, dl := range strings.Split(diff, "\n") {
			isAdd := strings.HasPrefix(dl, "+") && !strings.HasPrefix(dl, "+++")
			isDel := strings.HasPrefix(dl, "-") && !strings.HasPrefix(dl, "---")
			isHunk := strings.HasPrefix(dl, "@@")
			for wi, l := range wrapPlain(dl, dw) {
				if th.Plain {
					out = append(out, []cellSpan{spanPlain("     "), span(l, th.Body)})
					continue
				}
				switch {
				case isAdd:
					sign, rest := " ", l
					if wi == 0 && len(l) > 0 {
						sign, rest = l[:1], l[1:]
					}
					out = append(out, []cellSpan{spanPlain("     "), spanBg(sign, th.DiffAddSign), spanBg(padTo(rest, max(0, dw-1)), th.DiffAdd)})
				case isDel:
					sign, rest := " ", l
					if wi == 0 && len(l) > 0 {
						sign, rest = l[:1], l[1:]
					}
					out = append(out, []cellSpan{spanPlain("     "), spanBg(sign, th.DiffDelSign), spanBg(padTo(rest, max(0, dw-1)), th.DiffDel)})
				case isHunk:
					out = append(out, []cellSpan{spanPlain("     "), spanBg(padTo(l, dw), th.CodeMuted)})
				default:
					out = append(out, []cellSpan{spanPlain("     "), spanBg(padTo(l, dw), th.Code)})
				}
			}
		}
	}
	return out
}

func (m *ApprovalModal) renderBottom(w int) [][]cellSpan {
	th := m.theme
	rows := [][]cellSpan{ruleSpans(th, w, 0)}

	addKeys := func(pairs [][2]string) {
		var line []cellSpan
		var plainParts []string
		for i, pair := range pairs {
			if i > 0 {
				line = append(line, span(" · ", th.Subtle))
			}
			line = append(line, span(pair[0], th.Key), span(" "+pair[1], th.KeyLabel))
			plainParts = append(plainParts, pair[0]+" "+pair[1])
		}
		if spansWidth(line) <= w {
			rows = append(rows, line)
		} else {
			for _, l := range wrapPlain(strings.Join(plainParts, " · "), w) {
				rows = append(rows, []cellSpan{span(l, th.Muted)})
			}
		}
	}

	markErr := "✗ "
	if th.Plain {
		markErr = "error: "
	}

	switch {
	case m.expired():
		rows = append(rows, []cellSpan{span(clipDisplay(markErr+"Expired. This request can no longer be approved.", w), th.ErrBold)})
		addKeys([][2]string{{"r", "dismisses"}, {"Esc", "cancels the turn"}})
		return rows
	case m.blocked():
		rows = append(rows, wrapSpanRows("", th.ErrBold, markErr+"Can't approve: "+m.blockedReason(), w)...)
		addKeys([][2]string{{"r", "rejects"}, {"Esc", "closes"}})
		return rows
	}

	if m.meta.tier == approval.Tier1 {
		if th.Plain {
			addKeys([][2]string{{"a", "approves once"}, {"r / n", "rejects"}, {"Esc", "cancels the turn"}})
		} else {
			bar := []cellSpan{
				spanBg(" a  Approve once ", th.Btn),
				spanPlain("  "),
				spanBg(" r  Reject ", th.BtnSubtle),
				spanPlain("   "),
				span("Esc", th.Key),
				span(" Cancel turn", th.Muted),
			}
			if spansWidth(bar) <= w {
				rows = append(rows, bar)
			} else {
				addKeys([][2]string{{"a", "approves once"}, {"r / n", "rejects"}, {"Esc", "cancels the turn"}})
			}
		}
		return rows
	}

	if m.meta.salient == "" {
		rows = append(rows, wrapSpanRows("", th.ErrBold, "Approval is off: no unambiguous target name is available to re-type.", w)...)
		addKeys([][2]string{{"r", "rejects"}, {"Esc", "cancels the turn"}})
		return rows
	}

	if act := m.actionText(); act != "" {
		rows = append(rows, kvSpans(th, "", "Action", cardLabelWidth, act, th.Body, w, kvOpts{maxLines: 1})...)
	}

	prompt := "Type to confirm: " + m.meta.salient
	if m.meta.otherTargets == 1 {
		prompt += " (+1 other target, scroll to review)"
	} else if m.meta.otherTargets > 1 {
		prompt += fmt.Sprintf(" (+%d other targets, scroll to review)", m.meta.otherTargets)
	}
	rows = append(rows, wrapSpanRows("", th.ErrBold, prompt, w)...)

	typedN := ansi.StringWidth(m.input)
	targetN := ansi.StringWidth(m.meta.salient)
	fbText, fbStyle := "type name", th.Muted
	if typedN > 0 {
		fbText = fmt.Sprintf("%d/%d", typedN, targetN)
	}
	switch {
	case m.pasteRefused:
		fbText, fbStyle = "Pasting is off here. Type the name.", th.WarnBold
	case m.input == m.meta.salient:
		fbStyle = th.OKBold
		if th.Plain {
			fbText = "ok: matches"
		} else {
			fbText = "✓ matches"
		}
	}

	cleanIn := SafeLine(m.input)
	fieldW := max(8, min(38, w-ansi.StringWidth(fbText)-6))
	if ansi.StringWidth(cleanIn)+1 > fieldW {
		rs := []rune(cleanIn)
		for len(rs) > 0 && ansi.StringWidth("…"+string(rs))+1 > fieldW {
			rs = rs[1:]
		}
		cleanIn = "…" + string(rs)
	}
	var field cellSpan
	if th.Plain {
		field = span(cleanIn+"_", th.Body)
	} else {
		field = spanBg(padTo(" "+cleanIn+"_", fieldW), th.Code)
	}
	rows = append(rows, clipSpans([]cellSpan{span("› ", th.Accent), field, spanPlain("  "), span(fbText, fbStyle)}, w))

	readyPairs := [][2]string{{"Enter", "confirms"}, {"Ctrl+R", "rejects"}, {"Esc", "cancels the turn"}}
	unseenText := func(k int) string {
		unit := "lines"
		if k == 1 {
			unit = "line"
		}
		return fmt.Sprintf("%d %s not shown yet. Scroll over them to confirm · Ctrl+R rejects", k, unit)
	}
	scrollHelp := "Read to the end to confirm (↑↓ / Ctrl+D) · Ctrl+R rejects"
	helpH := max(1, len(wrapPlain(unseenText(max(m.unseen, len(m.seenLines), 100)), w)), len(wrapPlain(scrollHelp, w)))
	start := len(rows)
	switch {
	case m.reviewed():
		addKeys(readyPairs)
	case m.scroll+m.lastBodyH >= len(m.seenLines) && m.unseen > 0:
		rows = append(rows, wrapSpanRows("", th.WarnBold, unseenText(m.unseen), w)...)
	default:
		rows = append(rows, wrapSpanRows("", th.WarnBold, scrollHelp, w)...)
	}
	for len(rows)-start < helpH {
		rows = append(rows, nil)
	}
	return rows
}

func (m *ApprovalModal) actionText() string {
	card := m.pending.Request.Card
	return joinNonEmpty(" · ", cardLine(card.Action, maxCardLine), cardLine(card.Summary, maxCardLine))
}

func (m *ApprovalModal) remainingBadge() (string, lipgloss.Style) {
	exp := m.pending.Request.ExpiresAt
	if exp.IsZero() {
		return "", m.theme.Muted
	}
	d := exp.Sub(m.nowFn()).Round(time.Second)
	if d <= 0 {
		return "Expired", m.theme.ErrBold
	}
	if d <= 30*time.Second {
		return formatRemDuration(d) + " left", m.theme.WarnBold
	}
	if m.meta.tier == approval.Tier2 {
		return formatRemDuration(d) + " left", m.theme.Body
	}
	return formatRemDuration(d) + " left", m.theme.Muted
}

func formatRemDuration(d time.Duration) string {
	d = d.Round(time.Second)
	if d < 0 {
		d = 0
	}
	sec := int(d / time.Second)
	if sec >= 60 && sec%60 == 0 {
		return fmt.Sprintf("%dm", sec/60)
	}
	if sec >= 60 {
		return fmt.Sprintf("%dm %ds", sec/60, sec%60)
	}
	return fmt.Sprintf("%ds", sec)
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
