package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// ViewID identifies one of the four top-level workspace tabs.
type ViewID string

const (
	ViewChat      ViewID = "chat"
	ViewApprovals ViewID = "approvals"
	ViewJobs      ViewID = "jobs"
	ViewConfig    ViewID = "config"
)

// DefaultViewOrder defines the tab strip order and 1–4 number-key bindings.
var DefaultViewOrder = []ViewID{ViewChat, ViewApprovals, ViewJobs, ViewConfig}

// KeyHint is one short key/label pair rendered in the footer.
type KeyHint struct{ Key, Label string }

// View is a workspace tab hosted inside Shell. S3-08 (Approvals) and S3-09
// (Jobs, Config) implement View and register via Options.Views or Shell.SetView.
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

// Modal is a full-focus overlay rendered over the active view while keeping the
// persistent top status bar visible. S3-08's approval card dialog implements
// Modal and opens via OpenModalMsg or Shell.PushModal.
type Modal interface {
	Title() string
	Update(tea.Msg) (Modal, bool, tea.Cmd)
	View(maxWidth, maxHeight int) string
	Hints() []KeyHint
}

// OpenModalMsg pushes Modal onto the shell's modal stack.
type OpenModalMsg struct{ Modal Modal }

// CloseModalMsg pops the topmost modal from the shell's modal stack.
type CloseModalMsg struct{}

// SwitchViewMsg switches the active workspace tab to ID.
type SwitchViewMsg struct{ ID ViewID }

// ViewFocusedMsg notifies a view that it just became the active workspace tab.
type ViewFocusedMsg struct{ ID ViewID }

// OpenOnboardingMsg asks Shell to open the setup wizard (from Config view).
type OpenOnboardingMsg struct{}

// modalGuard ignores keys until a modal has been on screen for the input
// guard interval, so type-ahead (a double Enter) cannot answer it. Shell
// arms it with its clock and guard when the modal is pushed.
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

// ConfirmModal is a focused yes/no confirmation dialog rendered over the active view.
type ConfirmModal struct {
	modalGuard
	title, confirmLabel string
	lines               []string
	theme               Theme
	onConfirm           func() tea.Cmd
	// clipped is set by View when the dialog's text did not fit; confirming
	// is then refused until the terminal is enlarged.
	clipped bool
}

// NewConfirmModal builds a yes/no confirmation modal.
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
		// Pasted text and keys typed before the dialog was on screen for
		// the guard interval never answer it.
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
	// The prompt is never clipped; text that does not fit is cut with a
	// note, and confirming is refused until everything can be read.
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

// PlaceholderView is a one-line placeholder for tabs arriving in S3-08/S3-09.
type PlaceholderView struct {
	id             ViewID
	title, message string
	theme          Theme
}

// NewPlaceholderView creates a placeholder view for tab id.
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

// HelpModal is the small '?' keyboard shortcut overlay.
type HelpModal struct{ theme Theme }

// NewHelpModal creates the built-in keyboard help overlay.
func NewHelpModal(theme Theme) *HelpModal { return &HelpModal{theme: theme} }

func (h *HelpModal) Title() string    { return "Keyboard Shortcuts" }
func (h *HelpModal) Hints() []KeyHint { return []KeyHint{{Key: "Esc / F1", Label: "close help"}} }

func (h *HelpModal) Update(msg tea.Msg) (Modal, bool, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok {
		switch k.String() {
		case "esc", "?", "f1", "q", "enter", "ctrl+c":
			return h, true, nil
		}
	}
	return h, false, nil
}

func (h *HelpModal) View(maxWidth, maxHeight int) string {
	entries := [][2]string{
		{"Enter", "Send message"},
		{"Ctrl+J / Alt+Enter", "Insert newline"},
		{"Esc / Ctrl+C", "Cancel running turn (2nd Ctrl+C quits)"},
		{"Tab / Shift+Tab", "Switch views"},
		{"1–4 / Alt+1–4", "Jump to Chat, Approvals, Jobs, Config"},
		{"←/→ or s", "Switch section in Jobs view"},
		{"p / x / i / R", "Jobs: pause, run now, inspect, recover"},
		{"r / v / p / w", "Config: refresh, verify secrets, profile, wizard"},
		{"PgUp / PgDn", "Scroll transcript (pauses follow)"},
		{"End / Ctrl+G", "Jump to bottom and resume follow"},
		{"[ / ] or Ctrl+P/N", "Select previous / next tool call"},
		{"e / Ctrl+E", "Expand or collapse selected tool call"},
		{"/clear", "Clear visible transcript"},
		{"/exit or q", "Quit (q on empty input)"},
		{"F1 (or ? outside a draft)", "Toggle this help"},
	}
	innerW := min(max(24, maxWidth-6), 60)
	rows := []string{h.theme.Accent.Render(h.Title()), ""}
	for _, e := range entries {
		keyStr := h.theme.Accent.Render(clipDisplay(e[0], 18))
		pad := max(1, 20-lipgloss.Width(keyStr))
		rows = append(rows, keyStr+strings.Repeat(" ", pad)+h.theme.Body.Render(clipDisplay(e[1], max(8, innerW-20))))
	}
	if maxHeight > 6 && len(rows) > maxHeight-4 {
		rows = rows[:maxHeight-4]
	}
	return clampFrame(h.theme.ModalBorder.Width(min(maxWidth-2, innerW+4)).Render(strings.Join(rows, "\n")), maxWidth)
}
