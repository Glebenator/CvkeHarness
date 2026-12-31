// Implements the Approvals tab listing pending approval requests with two-line scannable rows
// and a docked selected-card preview panel at wide widths.

package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/approval"
)

type ApprovalsView struct {
	theme    Theme
	sources  []ApprovalSource
	nowFn    func() time.Time
	selected int
}

func NewApprovalsView(theme Theme, now func() time.Time, sources ...ApprovalSource) *ApprovalsView {
	if now == nil {
		now = time.Now
	}
	v := &ApprovalsView{theme: theme, nowFn: now}
	for _, s := range sources {
		v.AddSource(s)
	}
	return v
}

func (v *ApprovalsView) AddSource(src ApprovalSource) {
	if src != nil {
		v.sources = append(v.sources, src)
	}
}

func (v *ApprovalsView) Pending() []PendingApproval {
	var out []PendingApproval
	for _, src := range v.sources {
		out = append(out, src.PendingApprovals()...)
	}
	return out
}

func (v *ApprovalsView) ID() ViewID          { return ViewApprovals }
func (v *ApprovalsView) Title() string       { return "Approvals" }
func (v *ApprovalsView) Init() tea.Cmd       { return nil }
func (v *ApprovalsView) CapturesInput() bool { return false }

func (v *ApprovalsView) Badge() string {
	if n := len(v.Pending()); n > 0 {
		return strconv.Itoa(n)
	}
	return ""
}

func (v *ApprovalsView) Hints() []KeyHint {
	if len(v.Pending()) == 0 {
		return []KeyHint{{Key: "←→", Label: "Tabs"}, {Key: "?", Label: "Help"}, {Key: "q", Label: "Quit"}}
	}
	return []KeyHint{{Key: "↑↓", Label: "Select"}, {Key: "Enter", Label: "Open card"}, {Key: "←→", Label: "Tabs"}, {Key: "?", Label: "Help"}}
}

func (v *ApprovalsView) Update(msg tea.Msg) (View, tea.Cmd) {
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return v, nil
	}
	items := v.Pending()
	if len(items) == 0 {
		v.selected = 0
		return v, nil
	}
	v.selected = min(max(0, v.selected), len(items)-1)
	switch k.String() {
	case "up", "k":
		v.selected = max(0, v.selected-1)
	case "down", "j":
		v.selected = min(len(items)-1, v.selected+1)
	case "enter", " ", "o":
		chosen := items[v.selected]
		return v, func() tea.Msg { return OpenApprovalMsg{Pending: chosen} }
	}
	return v, nil
}

func approvalSourceText(src string) string {
	src = SafeLine(strings.TrimSpace(src))
	switch {
	case src == "" || src == "session":
		return "from Chat"
	case strings.HasPrefix(src, "job:"):
		return "from job " + strings.TrimPrefix(src, "job:")
	case src == "scheduled":
		return "from Jobs"
	case src == "recovery":
		return "from Recovery"
	default:
		return "from " + src
	}
}

func approvalRightSpan(th Theme, blockedReason string, expiresAt, now time.Time) (cellSpan, bool) {
	if reason := SafeLine(strings.TrimSpace(blockedReason)); reason != "" {
		lbl := "Blocked"
		if strings.Contains(strings.ToLower(reason), "polic") {
			lbl = "Policy changed"
		}
		return span(lbl, th.WarnBold), true
	}
	if !expiresAt.IsZero() {
		d := expiresAt.Sub(now).Round(time.Second)
		if d <= 0 {
			return span("Expired", th.ErrBold), true
		}
		st := th.Muted
		if d <= 30*time.Second {
			st = th.WarnBold
		}
		return span(formatRemDuration(d)+" left", st), true
	}
	return cellSpan{}, false
}

func approvalTargetMeta(card approval.EffectCard) []string {
	t := card.Target
	var parts []string
	if t.Local {
		parts = append(parts, "this machine")
	} else if host := cardIdent(t.Host, 40); host != "" {
		parts = append(parts, host)
	}
	env := envDisplayInfo(t.Environment, t.Verified)
	if !t.Local && env.set {
		parts = append(parts, env.text)
	}
	if card.Tainted() {
		parts = append(parts, "Tainted")
	}
	return parts
}

// twoLineApprovalSpans renders two scannable lines with uniformly padded severity chips.
func twoLineApprovalSpans(th Theme, sel bool, tier approval.Tier, title string, right cellSpan, hasRight bool, meta string, cols int) [][]cellSpan {
	var ch cellSpan
	if tier == approval.Tier2 {
		ch = chipSpan(th, "High-risk", chipDanger)
	} else {
		ch = chipSpan(th, "Approve once", chipWarn)
	}
	const chipW = 14
	gap := spanPlain(strings.Repeat(" ", max(1, chipW-ansi.StringWidth(ch.text)+1)))
	left1 := []cellSpan{spanPlain("  "), ptrSpan(th, sel), ch, gap, span(title, th.Body)}
	var right1 []cellSpan
	if hasRight {
		right1 = []cellSpan{right, spanPlain("  ")}
	}
	line1 := lrSpans(left1, right1, cols)
	line2 := clipSpans([]cellSpan{spanPlain(strings.Repeat(" ", 4+chipW+1)), span(meta, th.Muted)}, cols)
	if sel && !th.Plain {
		return [][]cellSpan{selRowSpans(th, line1, cols), selRowSpans(th, line2, cols)}
	}
	return [][]cellSpan{line1, line2}
}

func (v *ApprovalsView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	th := v.theme
	items := v.Pending()
	if len(items) == 0 {
		rows := [][]cellSpan{
			nil,
			{spanPlain("  "), span("No approvals pending", th.Bold)},
		}
		rows = append(rows, wrapSpanRows("  ", th.Muted, "When an action needs confirmation, its Effect Card appears here.", width)...)
		fitted := fitSpanHeight(rows, height)
		lines := make([]string, len(fitted))
		for i, r := range fitted {
			lines[i] = clampFrame(renderSpans(th, clampSpans(r, width)), width)
		}
		return strings.Join(lines, "\n")
	}

	v.selected = min(max(0, v.selected), len(items)-1)
	now := v.nowFn()

	showPreview := width >= 100 && height >= 16
	var preview [][]cellSpan
	if showPreview {
		it := items[v.selected]
		card := it.Request.Card
		meta := inspectCard(card)
		t := card.Target
		env := envDisplayInfo(t.Environment, t.Verified)
		w := width - 4

		var inner [][]cellSpan
		titleText := joinNonEmpty(" · ", fallback(cardLine(card.Action, 40), "action"), cardLine(card.Summary, 80))
		openHint := "↵ Enter opens"
		if th.Plain {
			openHint = "Enter opens"
		}
		inner = append(inner, lrSpans([]cellSpan{spanPlain("  "), span(titleText, th.Bold)}, []cellSpan{span(openHint, th.Muted), spanPlain("  ")}, w+2))

		targetVal := fallback(cardIdent(t.Host, 40), "unknown host")
		if t.Local {
			targetVal = "this machine (" + fallback(cardIdent(t.Host, 40), "localhost") + ")"
		} else if env.set {
			targetVal += " · " + env.text
		}
		inner = append(inner, kvSpans(th, "  ", "Target", 15, targetVal, th.Body, w, kvOpts{maxLines: 1})...)

		revSt := th.Warn
		switch card.Reversibility {
		case approval.Irreversible:
			revSt = th.Err
		case approval.Recoverable:
			revSt = th.OK
		case approval.Reversible:
			revSt = th.Body
		}
		inner = append(inner, kvSpans(th, "  ", "Reversibility", 15, fallback(meta.reversibility, "Reversible"), revSt, w, kvOpts{maxLines: 1})...)

		if cmd := cardBlock(card.Command, maxCardBlock); cmd != "" {
			firstLine, _, _ := strings.Cut(cmd, "\n")
			inner = append(inner, kvSpans(th, "  ", "Command", 15, firstLine, th.Body, w, kvOpts{maxLines: 1})...)
		}
		if reason := cardLine(it.Request.Reason, maxCardLine); reason != "" {
			inner = append(inner, kvSpans(th, "  ", "Reason", 15, reason, th.Muted, w, kvOpts{maxLines: 1})...)
		}

		panel := panelizeSpans(th, inner, width)
		if th.Plain {
			preview = append(preview, titledRuleSpans(th, "Selected card", "", width, 2, th.MutedBold))
		} else {
			preview = append(preview, nil)
		}
		preview = append(preview, panel...)
	}

	listH := max(1, height-len(preview))
	head := [][]cellSpan{
		nil,
		lrSpans([]cellSpan{spanPlain("  "), span(fmt.Sprintf("Pending approvals (%d)", len(items)), th.Bold)}, nil, width),
		{spanPlain("  "), span("Press Enter to open the Effect Card", th.Muted)},
		nil,
	}
	avail := max(2, listH-len(head))
	const per = 3
	maxItems := max(1, (avail+1)/per)
	start := 0
	if len(items) > maxItems {
		start = min(max(0, v.selected-maxItems+1), len(items)-maxItems)
	}
	end := min(len(items), start+maxItems)
	if len(items) > maxItems {
		head[2] = []cellSpan{spanPlain("  "), span(fmt.Sprintf("Press Enter to open the Effect Card · %d-%d of %d", start+1, end, len(items)), th.Muted)}
	}

	rows := append([][]cellSpan(nil), head...)
	for i := start; i < end; i++ {
		it := items[i]
		card := it.Request.Card
		meta := inspectCard(card)
		metaParts := approvalTargetMeta(card)
		metaParts = append(metaParts, approvalSourceText(it.Source))
		title := joinNonEmpty(" · ", fallback(cardLine(card.Action, 40), "action"), cardLine(card.Summary, 80))
		right, hasRight := approvalRightSpan(th, it.BlockedReason, it.Request.ExpiresAt, now)
		if i > start {
			rows = append(rows, nil)
		}
		rows = append(rows, twoLineApprovalSpans(th, i == v.selected, meta.tier, title, right, hasRight, strings.Join(metaParts, " · "), width)...)
	}

	all := append(fitSpanHeight(rows, listH), preview...)
	all = fitSpanHeight(all, height)
	lines := make([]string, len(all))
	for i, r := range all {
		lines[i] = clampFrame(renderSpans(th, clampSpans(r, width)), width)
	}
	return strings.Join(lines, "\n")
}
