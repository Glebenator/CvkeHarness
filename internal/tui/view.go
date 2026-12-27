// Defines View, InlineView, and Modal interfaces, navigation messages, ConfirmModal,
// PlaceholderView, and the inline Keyboard Shortcuts HelpView.

package tui

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

type ViewID string

const (
	ViewChat      ViewID = "chat"
	ViewApprovals ViewID = "approvals"
	ViewJobs      ViewID = "jobs"
	ViewConfig    ViewID = "config"
)

var DefaultViewOrder = []ViewID{ViewChat, ViewApprovals, ViewJobs, ViewConfig}

type KeyHint struct{ Key, Label string }

type View interface {
	ID() ViewID
	Title() string
	Badge() string
	Init() tea.Cmd
	Update(tea.Msg) (View, tea.Cmd)
	View(width, height int) string
	Hints() []KeyHint
	CapturesInput() bool
}

// InlineView takes over the Shell body (below tabs, above footer) until closed,
// used for non-confirmation reference views such as Help and Recovery Inspect.
type InlineView interface {
	Title() string
	Update(tea.Msg) (InlineView, bool, tea.Cmd)
	View(width, height int) string
	Hints() []KeyHint
}

type Modal interface {
	Title() string
	Update(tea.Msg) (Modal, bool, tea.Cmd)
	View(maxWidth, maxHeight int) string
	Hints() []KeyHint
}

type OpenModalMsg struct{ Modal Modal }

type CloseModalMsg struct{}

type OpenInlineMsg struct{ View InlineView }

type CloseInlineMsg struct{}

type OpenHelpMsg struct{}

type SwitchViewMsg struct{ ID ViewID }

type ViewFocusedMsg struct{ ID ViewID }

type modalGuard struct {
	now     func() time.Time
	guard   time.Duration
	shownAt time.Time
	shown   bool
}

func (g *modalGuard) armGuard(now func() time.Time, d time.Duration) { g.now, g.guard = now, d }

func (g *modalGuard) clock() time.Time {
	if g.now == nil {
		return time.Now()
	}
	return g.now()
}

func (g *modalGuard) markShown() {
	if !g.shown {
		g.shown, g.shownAt = true, g.clock()
	}
}

func (g *modalGuard) ready() bool {
	d := g.guard
	if g.now == nil && d == 0 {
		d = DefaultInputGuard
	}
	return g.shown && g.clock().Sub(g.shownAt) >= d
}

var confirmKVRe = regexp.MustCompile(`^(\S+ {2,})(.+)$`)

type ConfirmModal struct {
	modalGuard
	title, confirmLabel    string
	lines                  []string
	theme                  Theme
	onConfirm              func() tea.Cmd
	clipped                bool
	danger, cancelSelected bool
}

func NewConfirmModal(title string, lines []string, confirmLabel string, theme Theme, onConfirm func() tea.Cmd) *ConfirmModal {
	if confirmLabel == "" {
		confirmLabel = "Confirm"
	}
	return &ConfirmModal{title: title, lines: lines, confirmLabel: confirmLabel, theme: theme, onConfirm: onConfirm}
}

func (m *ConfirmModal) Title() string { return m.title }
func (m *ConfirmModal) Hints() []KeyHint {
	if m.clipped {
		return []KeyHint{{Key: "n", Label: "Cancel"}}
	}
	label := capFirst(m.confirmLabel)
	if m.cancelSelected {
		label = "Cancel"
	}
	return []KeyHint{{"←→", "Choose"}, {"Enter", label}, {"Esc", "Cancel"}}
}

func (m *ConfirmModal) Update(msg tea.Msg) (Modal, bool, tea.Cmd) {
	k, ok := msg.(tea.KeyMsg)
	if !ok || k.Paste || !m.ready() {
		return m, false, nil
	}
	switch k.String() {
	case "left", "right", "up", "down":
		m.cancelSelected = k.Type == tea.KeyRight || k.Type == tea.KeyDown
		return m, false, nil
	case "y", "Y", "enter":
		if k.Type == tea.KeyEnter && m.cancelSelected {
			return m, true, nil
		}
		if m.clipped {
			return m, false, nil
		}
		var cmd tea.Cmd
		if m.onConfirm != nil {
			cmd = m.onConfirm()
		}
		return m, true, cmd
	case "n", "N", "esc", "ctrl+c":
		return m, true, nil
	}
	return m, false, nil
}

func (m *ConfirmModal) View(maxWidth, maxHeight int) string {
	m.markShown()
	if maxWidth <= 0 || maxHeight <= 0 {
		return ""
	}
	th := m.theme
	cw := max(16, min(maxWidth-8, 68))
	rows := [][]cellSpan{
		{span(clipDisplay(SafeLine(m.title), cw), th.Bold)},
		nil,
	}
	for _, raw := range m.lines {
		safe := SafeLine(raw)
		if safe == "" {
			rows = append(rows, nil)
			continue
		}
		if match := confirmKVRe.FindStringSubmatch(safe); match != nil {
			label := strings.TrimRight(match[1], " ")
			rows = append(rows, kvSpans(th, "", label, ansi.StringWidth(match[1]), match[2], th.Body, cw, kvOpts{})...)
		} else if strings.HasPrefix(safe, " ") {
			trimmed := strings.TrimLeft(safe, " ")
			ind := safe[:len(safe)-len(trimmed)]
			for _, wl := range wrapPlain(trimmed, max(8, cw-ansi.StringWidth(ind))) {
				rows = append(rows, []cellSpan{spanPlain(ind), span(wl, th.Body)})
			}
		} else {
			for _, wl := range wrapPlain(safe, cw) {
				rows = append(rows, []cellSpan{span(wl, th.Body)})
			}
		}
	}
	label := capFirst(SafeLine(m.confirmLabel))
	primary, cancel := btnSpan(th, label, m.danger), span("Cancel", th.Muted)
	if m.cancelSelected {
		primary, cancel = span(label, th.Muted), btnSpan(th, "Cancel", false)
	}
	prompt := [][]cellSpan{
		nil,
		{primary, spanPlain("   "), cancel},
		{
			span("y", th.Key), span(" confirms · ", th.Muted),
			span("n", th.Key), span(" or ", th.Muted), span("Esc", th.Key), span(" cancels", th.Muted),
		},
	}
	m.clipped = false
	avail := maxHeight - 4
	if len(rows)+len(prompt) > avail {
		m.clipped = true
		keep := max(0, avail-3)
		kept := min(keep, len(rows))
		hidden := len(rows) - kept
		rows = rows[:kept]
		warnPrefix := "▲ "
		if th.Plain {
			warnPrefix = "warning: "
		}
		unit := "lines"
		if hidden == 1 {
			unit = "line"
		}
		warnMsg := fmt.Sprintf("%s%d more %s. Enlarge the terminal to confirm.", warnPrefix, hidden, unit)
		warnRows := wrapSpanRows("", th.WarnBold, warnMsg, cw)
		if len(warnRows) > 0 {
			rows = append(rows, warnRows[0])
		}
		prompt = [][]cellSpan{{
			span("n", th.Key), span(" or ", th.Muted), span("Esc", th.Key), span(" cancels", th.Muted),
		}}
	}
	rows = append(rows, prompt...)
	if fit := max(1, maxHeight-4); len(rows) > fit {
		rows = rows[len(rows)-fit:]
	}
	clipped := make([][]cellSpan, len(rows))
	for i, r := range rows {
		clipped[i] = clipSpans(r, cw)
	}
	box := renderSpanBox(th, clipped, cw, boxRounded, th.AccentBorder, 2, 1, th.Surface)
	lines := make([]string, len(box))
	for i, r := range box {
		lines[i] = clampFrame(renderSpans(th, clampSpans(r, maxWidth)), maxWidth)
	}
	return strings.Join(lines, "\n")
}

type PlaceholderView struct {
	id             ViewID
	title, message string
	theme          Theme
}

func NewPlaceholderView(id ViewID, title, message string, theme Theme) *PlaceholderView {
	return &PlaceholderView{id: id, title: title, message: message, theme: theme}
}

func (p *PlaceholderView) ID() ViewID                     { return p.id }
func (p *PlaceholderView) Title() string                  { return p.title }
func (p *PlaceholderView) Badge() string                  { return "" }
func (p *PlaceholderView) Init() tea.Cmd                  { return nil }
func (p *PlaceholderView) CapturesInput() bool            { return false }
func (p *PlaceholderView) Update(tea.Msg) (View, tea.Cmd) { return p, nil }
func (p *PlaceholderView) Hints() []KeyHint {
	return []KeyHint{{Key: "1-4", Label: "Tabs"}, {Key: "?", Label: "Help"}, {Key: "q", Label: "Quit"}}
}

func (p *PlaceholderView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	lines := wrapPlain(SafeLine(p.message), max(1, width-4))
	var out []string
	if height > 2 {
		out = append(out, "")
	}
	for _, line := range lines {
		out = append(out, "  "+p.theme.Muted.Render(line))
	}
	return clampFrame(strings.Join(out, "\n"), width)
}

type helpSection struct {
	title   string
	entries [][2]string
}

var helpSections = []helpSection{
	{
		title: "Navigation",
		entries: [][2]string{
			{"1-4", "Jump to Chat, Approvals, Jobs, or Config (when not typing)"},
			{"← / →", "Switch tabs and Jobs sections"},
			{"Tab / Shift+Tab", "Switch tabs even while typing"},
			{"↑ / ↓  (or j / k)", "Move selection or scroll a line"},
			{"Ctrl+U / Ctrl+D", "Scroll half a page up or down"},
			{"g / G", "Jump to top or bottom (when not typing)"},
			{"?", "Toggle this keyboard reference (or /help in Chat)"},
			{"q", "Quit outside the composer"},
			{"Ctrl+C", "Cancel turn or quit when idle"},
		},
	},
	{
		title: "Chat",
		entries: [][2]string{
			{"↑ / ↓", "Choose draft or recall prompt"},
			{"Enter", "Load draft, send or run command"},
			{"Shift+Enter / Ctrl+J", "Insert a newline in the prompt"},
			{"/", "Open inline command palette above the composer"},
			{"/approve", "Review the last blocked action and allow it once"},
			{"[ / ]  (or Ctrl+P/N)", "Select previous or next tool call"},
			{"e  (or Ctrl+E)", "Toggle selected tool details"},
			{"Esc", "Cancel running turn, close palette, or focus transcript"},
			{"i", "Return to composer"},
			{"m", "Toggle Markdown source in color"},
			{"p / n", "Browse Markdown blocks and links"},
			{"Enter / ← →", "Fold code or section / pan table"},
			{"y / o", "Copy code or URL / open web link"},
			{"Ctrl+G", "Jump to bottom and resume follow"},
			{"Ctrl+B", "Toggle sidebar with empty draft"},
		},
	},
	{
		title: "Approvals & Effect Cards",
		entries: [][2]string{
			{"Enter / Space", "Open selected Effect Card"},
			{"↑ / ↓  ·  Ctrl+U/D", "Scroll card details (Tier 2 requires reading to the end)"},
			{"Ctrl+E / Ctrl+T", "Expand or collapse effects list / taint sources"},
			{"a / r  (Tier 1)", "Approve once / reject action"},
			{"Type name + Enter", "Confirm high-risk Tier 2 action (Ctrl+R rejects)"},
			{"Esc", "Close card or cancel running turn"},
		},
	},
	{
		title: "Jobs & Config",
		entries: [][2]string{
			{"↑ / ↓  + Enter", "Config settings or job actions"},
			{"p / x", "Jobs: pause or resume job / queue immediate run"},
			{"i / R", "Recovery: inspect manifest / start restore"},
			{"c", "Open Config › Connection from Approvals, Jobs, or Config"},
			{"r / v / d", "Config: refresh doctor / check secret helpers / toggle passing checks"},
			{"p", "Config: change security profile inline"},
		},
	},
}

// HelpView is a full-body inline Keyboard Shortcuts reference (replaces the old floating modal).
type HelpView struct {
	theme     Theme
	scroll    int
	maxScroll int
	bodyH     int
}

func NewHelpView(theme Theme) *HelpView { return &HelpView{theme: theme} }

func (h *HelpView) Title() string { return "Keyboard shortcuts" }

func (h *HelpView) Hints() []KeyHint {
	return []KeyHint{
		{Key: "↑↓", Label: "Scroll"},
		{Key: "Ctrl+U/D", Label: "Half page"},
		{Key: "Esc", Label: "Close"},
	}
}

func (h *HelpView) Update(msg tea.Msg) (InlineView, bool, tea.Cmd) {
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return h, false, nil
	}
	half := max(1, h.bodyH/2)
	if half == 0 {
		half = 5
	}
	switch k.String() {
	case "up", "k":
		h.scroll = max(0, h.scroll-1)
	case "down", "j":
		h.scroll = min(h.maxScroll, h.scroll+1)
	case "ctrl+u", "pgup":
		h.scroll = max(0, h.scroll-half)
	case "ctrl+d", "pgdown", " ":
		h.scroll = min(h.maxScroll, h.scroll+half)
	case "g", "home":
		h.scroll = 0
	case "G", "end":
		h.scroll = h.maxScroll
	case "esc", "?", "q", "f1", "ctrl+/", "ctrl+_":
		return h, true, nil
	}
	return h, false, nil
}

func (h *HelpView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	th := h.theme
	const keyW = 22
	stacked := width < 64
	w := max(8, width-2)

	var body [][]cellSpan
	for si, sec := range helpSections {
		if si > 0 {
			body = append(body, nil)
		}
		body = append(body, []cellSpan{spanPlain("  "), span(sec.title, th.MutedBold)})
		for _, e := range sec.entries {
			k, d := e[0], e[1]
			if stacked {
				body = append(body, []cellSpan{spanPlain("    "), span(k, th.Key)})
				body = append(body, wrapSpanRows("      ", th.Body, d, w)...)
				continue
			}
			headIndent := "    " + strings.Repeat(" ", keyW)
			wrapped := wrapPlain(d, max(12, w-ansi.StringWidth(headIndent)))
			for i, l := range wrapped {
				if i == 0 {
					body = append(body, []cellSpan{spanPlain("    "), span(padTo(clipDisplay(k, keyW-2), keyW), th.Key), span(l, th.Body)})
				} else {
					body = append(body, []cellSpan{spanPlain(headIndent), span(l, th.Body)})
				}
			}
		}
	}

	bodyH := max(1, height-2)
	h.maxScroll = max(0, len(body)-bodyH)
	h.bodyH = bodyH
	h.scroll = min(max(0, h.scroll), h.maxScroll)

	var right []cellSpan
	if h.maxScroll > 0 {
		right = append(right,
			span(fmt.Sprintf("%d-%d of %d", h.scroll+1, min(len(body), h.scroll+bodyH), len(body)), th.Subtle),
			span(" · ", th.Subtle),
		)
	}
	right = append(right, span("Esc or ? to close", th.Muted), spanPlain("  "))

	head := [][]cellSpan{
		lrSpans([]cellSpan{spanPlain("  "), span("Keyboard shortcuts", th.Bold)}, right, width),
		ruleSpans(th, width, 2),
	}
	vis := body[h.scroll:min(len(body), h.scroll+bodyH)]
	all := make([][]cellSpan, 0, height)
	all = append(all, head...)
	all = append(all, vis...)
	all = fitSpanHeight(all, height)
	lines := make([]string, len(all))
	for i, r := range all {
		lines[i] = clampFrame(renderSpans(th, clampSpans(r, width)), width)
	}
	return strings.Join(lines, "\n")
}
