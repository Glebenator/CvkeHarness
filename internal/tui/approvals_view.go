package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/approval"
)

// ApprovalsView implements the "2 Approvals" tab, aggregating pending requests
// from the live session broker and any additional ApprovalSource.
type ApprovalsView struct {
	theme    Theme
	sources  []ApprovalSource
	nowFn    func() time.Time
	selected int
}

// NewApprovalsView constructs an ApprovalsView bound to theme and sources.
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

// AddSource registers an additional source of pending approval requests.
func (v *ApprovalsView) AddSource(src ApprovalSource) {
	if src != nil {
		v.sources = append(v.sources, src)
	}
}

// Pending returns all currently awaiting requests across registered sources.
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
		return []KeyHint{{Key: "1-4/Tab", Label: "views"}, {Key: "F1", Label: "help"}, {Key: "q", Label: "quit"}}
	}
	return []KeyHint{{Key: "↑↓/jk", Label: "select"}, {Key: "Enter", Label: "review card"}, {Key: "1-4/Tab", Label: "views"}, {Key: "F1", Label: "help"}}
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

func (v *ApprovalsView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	items := v.Pending()
	if len(items) == 0 {
		var rows []string
		if height > 2 {
			rows = append(rows, "")
		}
		rows = append(rows, " "+v.theme.Muted.Render("No approvals pending."))
		for _, l := range wrapPlain("When an action needs your confirmation, its Effect Card will appear here.", max(1, width-2)) {
			rows = append(rows, " "+v.theme.Muted.Render(l))
		}
		return clampFrame(strings.Join(rows, "\n"), width)
	}
	v.selected = min(max(0, v.selected), len(items)-1)
	rows := []string{" " + v.theme.Bold.Render(fmt.Sprintf("Pending approvals (%d) — press Enter to open Effect Card", len(items))), ""}
	for i, it := range items {
		meta := inspectCard(it.Request.Card)
		ptr, tierTag := "  ", "[Tier 1]"
		if i == v.selected {
			ptr = "▸ "
		}
		if meta.tier == approval.Tier2 {
			tierTag = "[TIER 2]"
		}
		line := ptr + tierTag + " " + fallback(cardLine(it.Request.Card.Action, 40), "action")
		if sum := cardLine(it.Request.Card.Summary, 80); sum != "" {
			line += " — " + sum
		}
		if host := cardIdent(it.Request.Card.Target.Host, 40); host != "" {
			line += " · " + host
		}
		if meta.prod {
			line += " [PROD]"
		}
		if it.Request.Card.Tainted() {
			line += " [TAINTED]"
		}
		if src := cardLine(it.Source, 24); src != "" {
			line += " (" + src + ")"
		}
		if reason := SafeLine(strings.TrimSpace(it.BlockedReason)); reason != "" {
			line += " [" + reason + "]"
		} else if exp := it.Request.ExpiresAt; !exp.IsZero() {
			if d := exp.Sub(v.nowFn()).Round(time.Second); d <= 0 {
				line += " [EXPIRED]"
			} else {
				line += " [" + formatRemDuration(d) + " left]"
			}
		}
		st := v.theme.Body
		if i == v.selected {
			st = v.theme.Selected
		} else if meta.tier == approval.Tier2 {
			st = v.theme.ErrBold
		}
		rows = append(rows, " "+st.Render(clipDisplay(line, max(1, width-2))))
	}
	return clampFrame(strings.Join(rows[:min(len(rows), height)], "\n"), width)
}
