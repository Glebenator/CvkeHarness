// Defines View and Modal interfaces, navigation messages, ConfirmModal, PlaceholderView, and
// HelpModal.

package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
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

type Modal interface {
	Title() string
	Update(tea.Msg) (Modal, bool, tea.Cmd)
	View(maxWidth, maxHeight int) string
	Hints() []KeyHint
}

type OpenModalMsg struct{ Modal Modal }

type CloseModalMsg struct{}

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

type ConfirmModal struct {
	modalGuard
	title, confirmLabel string
	lines               []string
	theme               Theme
	onConfirm           func() tea.Cmd
	clipped             bool
}

func NewConfirmModal(title string, lines []string, confirmLabel string, theme Theme, onConfirm func() tea.Cmd) *ConfirmModal {
	if confirmLabel == "" {
		confirmLabel = "confirm"
	}
	return &ConfirmModal{title: title, lines: lines, confirmLabel: confirmLabel, theme: theme, onConfirm: onConfirm}
}

func (m *ConfirmModal) Title() string { return m.title }
func (m *ConfirmModal) Hints() []KeyHint {
	return []KeyHint{{Key: "y/Enter", Label: m.confirmLabel}, {Key: "n/Esc", Label: "cancel"}}
}

func (m *ConfirmModal) Update(msg tea.Msg) (Modal, bool, tea.Cmd) {
	k, ok := msg.(tea.KeyMsg)
	if !ok || k.Paste || !m.ready() {
		return m, false, nil
	}
	switch k.String() {
	case "y", "Y", "enter":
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
	innerW := min(max(24, maxWidth-6), 72)
	rows := []string{m.theme.Accent.Render(clipDisplay(SafeLine(m.title), innerW)), ""}
	for _, raw := range m.lines {
		if raw == "" {
			rows = append(rows, "")
			continue
		}
		for _, wl := range wrapPlain(SafeLine(raw), innerW) {
			rows = append(rows, m.theme.Body.Render(wl))
		}
	}
	prompt := []string{""}
	for _, l := range wrapPlain("Press [y] or Enter to "+SafeLine(m.confirmLabel)+" · [n] or Esc to cancel", innerW) {
		prompt = append(prompt, m.theme.Accent.Render(l))
	}
	m.clipped = false
	if avail := maxHeight - 4; len(rows)+len(prompt) > avail {
		m.clipped = true
		keep := max(0, avail-len(prompt)-1)
		rows = append(rows[:min(keep, len(rows))], m.theme.WarnBold.Render(clipDisplay(fmt.Sprintf("… %d more line(s) — enlarge the terminal to confirm", len(rows)-min(keep, len(rows))), innerW)))
		prompt = []string{m.theme.Muted.Render(clipDisplay("[n] or Esc to cancel", innerW))}
	}
	rows = append(rows, prompt...)
	if fit := max(1, maxHeight-4); len(rows) > fit {
		rows = rows[len(rows)-fit:]
	}
	return clampFrame(m.theme.ModalBorder.Width(min(maxWidth-2, innerW+4)).Render(strings.Join(rows, "\n")), maxWidth)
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
	return []KeyHint{{Key: "1-4/Tab", Label: "views"}, {Key: "F1", Label: "help"}, {Key: "q", Label: "quit"}}
}

func (p *PlaceholderView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	lines := wrapPlain(SafeLine(p.message), max(1, width-2))
	var b strings.Builder
	if height > 2 {
		b.WriteByte('\n')
	}
	for i, line := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(" " + p.theme.Muted.Render(line))
	}
	return clampFrame(b.String(), width)
}

var helpEntries = [][2]string{
	{"Enter", "Send message"},
	{"Ctrl+J / Alt+Enter", "Insert newline"},
	{"Esc / Ctrl+C", "Cancel running turn (Esc in Chat; 2nd Ctrl+C quits)"},
	{"Tab / Shift+Tab", "Switch views"},
	{"1–4 / Alt+1–4", "Jump to Chat, Approvals, Jobs, Config"},
	{"←/→ or s", "Switch section in Jobs view"},
	{"p / x / i / R", "Jobs: pause, run now, inspect, recover"},
	{"c / /connect", "Connect a model (/connect in Chat)"},
	{"r / v / p", "Config: refresh, check helpers, profile"},
	{"PgUp / PgDn", "Scroll transcript (pauses follow)"},
	{"End / Ctrl+G", "Jump to bottom and resume follow"},
	{"[ / ] or Ctrl+P/N", "Select previous / next tool call"},
	{"e / Ctrl+E", "Expand or collapse selected tool call"},
	{"/clear · /exit", "Clear transcript; quit (q when idle)"},
	{"F1 or ?", "Toggle help (? outside input)"},
}

type HelpModal struct {
	theme     Theme
	scroll    int
	maxScroll int
	pageStep  int
	overflows bool
}

func NewHelpModal(theme Theme) *HelpModal { return &HelpModal{theme: theme} }

func (h *HelpModal) Title() string { return "Keyboard shortcuts" }
func (h *HelpModal) Hints() []KeyHint {
	if h.overflows {
		return []KeyHint{{Key: "↑↓", Label: "scroll"}, {Key: "Esc / F1", Label: "Close help"}}
	}
	return []KeyHint{{Key: "Esc / F1", Label: "Close help"}}
}

func (h *HelpModal) Update(msg tea.Msg) (Modal, bool, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok {
		step := h.pageStep
		if step <= 0 {
			step = 4
		}
		switch k.String() {
		case "esc", "?", "f1", "q", "enter", "ctrl+c":
			return h, true, nil
		case "up", "k":
			h.scroll = max(0, h.scroll-1)
		case "down", "j":
			if h.overflows {
				h.scroll = min(h.maxScroll, h.scroll+1)
			} else {
				h.scroll++
			}
		case "pgup":
			h.scroll = max(0, h.scroll-step)
		case "pgdown":
			if h.overflows {
				h.scroll = min(h.maxScroll, h.scroll+step)
			} else {
				h.scroll += step
			}
		case "home":
			h.scroll = 0
		}
	}
	return h, false, nil
}

func (h *HelpModal) View(maxWidth, maxHeight int) string {
	innerW := min(max(24, maxWidth-6), 60)
	rows := []string{h.theme.Accent.Render(h.Title()), ""}
	blocks := make([][]string, len(helpEntries))
	totalBody := 0
	for i, e := range helpEntries {
		blocks[i] = helpEntryRows(h.theme, e[0], e[1], innerW)
		totalBody += len(blocks[i])
	}
	if maxHeight > 6 {
		bodyVis := max(1, maxHeight-6)
		if totalBody > bodyVis {
			h.overflows = true
			maxScroll := len(blocks) - 1
			used := len(blocks[maxScroll])
			for maxScroll > 0 && used+len(blocks[maxScroll-1]) <= bodyVis {
				maxScroll--
				used += len(blocks[maxScroll])
			}
			h.maxScroll = maxScroll
			h.scroll = min(max(0, h.scroll), maxScroll)
			var vis []string
			shown := 0
			for i := h.scroll; i < len(blocks); i++ {
				if len(vis) > 0 && len(vis)+len(blocks[i]) > bodyVis {
					break
				}
				vis = append(vis, blocks[i]...)
				shown++
				if len(vis) >= bodyVis {
					break
				}
			}
			if len(vis) > bodyVis {
				vis = vis[:bodyVis]
			}
			h.pageStep = max(1, shown)
			rows = append(rows, vis...)
		} else {
			h.overflows, h.scroll, h.maxScroll, h.pageStep = false, 0, 0, len(blocks)
			for _, b := range blocks {
				rows = append(rows, b...)
			}
		}
	} else {
		h.overflows, h.scroll, h.maxScroll, h.pageStep = false, 0, 0, len(blocks)
		for _, b := range blocks {
			rows = append(rows, b...)
		}
	}
	return clampFrame(h.theme.ModalBorder.Width(min(maxWidth-2, innerW+4)).Render(strings.Join(rows, "\n")), maxWidth)
}

func helpEntryRows(th Theme, key, desc string, innerW int) []string {
	if innerW >= 60 {
		keyStr := th.Accent.Render(clipDisplay(key, 18))
		pad := max(1, 20-lipgloss.Width(keyStr))
		return []string{keyStr + strings.Repeat(" ", pad) + th.Body.Render(clipDisplay(desc, max(8, innerW-20)))}
	}
	kw := ansi.StringWidth(key)
	if kw+2+ansi.StringWidth(desc) <= innerW {
		return []string{th.Accent.Render(key) + "  " + th.Body.Render(desc)}
	}
	keyStr := th.Accent.Render(clipDisplay(key, innerW))
	if rem := innerW - kw - 2; rem >= 8 {
		if first, rest := splitFirstLine(desc, rem); first != "" {
			rows := []string{keyStr + "  " + th.Body.Render(first)}
			if rest != "" {
				rows = append(rows, wrapRows("  ", th.Body, rest, innerW)...)
			}
			return rows
		}
	}
	rows := []string{keyStr}
	return append(rows, wrapRows("  ", th.Body, desc, innerW)...)
}

func splitFirstLine(s string, width int) (first, rest string) {
	words := strings.Fields(s)
	if len(words) == 0 || ansi.StringWidth(words[0]) > width {
		return "", s
	}
	n := 1
	used := ansi.StringWidth(words[0])
	for n < len(words) {
		w := ansi.StringWidth(words[n])
		if used+1+w > width {
			break
		}
		used += 1 + w
		n++
	}
	return strings.Join(words[:n], " "), strings.Join(words[n:], " ")
}
