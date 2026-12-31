package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// These are editable prompts. Choosing one never dispatches a tool or a turn.
type starter struct {
	command, title, detail, prompt string
}

var starters = []starter{
	{"/project", "Project map", "Structure, build and tests",
		"Inspect the current working directory. Summarize the project, its main components, and how to build, test and run it. Cite the relevant files and flag any missing instructions. Do not run project scripts."},
	{"/docker", "Containers", "Health, restarts, errors",
		"Inspect Docker containers and Compose projects on this host. Find unhealthy or restarting containers and summarize relevant recent errors. Redact secrets."},
	{"/health", "Host health", "Load, RAM, failed services",
		"Check uptime, CPU load, memory, disk usage and failed services on this host. Flag anything urgent and explain what to check next."},
	{"/logs", "Service logs", "Failures and likely causes",
		"Find recently failed services and check their last hour of logs. Group recurring errors, redact secrets and suggest a fix with supporting evidence."},
	{"/plan", "Change plan", "Impact, checks, rollback",
		"Help me plan a change. Ask for the goal and target if they are unclear. Identify dependencies, likely impact, implementation steps, verification checks and a rollback procedure."},
	{"/disk", "Disk usage", "Volumes and large folders",
		"Check filesystem space and inode use. For volumes under pressure, identify the biggest directories and estimate safe cleanup options. Do not delete anything."},
	{"/updates", "Maintenance", "Updates and reboot needs",
		"Using only existing local metadata, list pending system updates and whether a reboot is required. Suggest a maintenance plan with verification and rollback steps."},
}

func (c *ChatView) canStart() bool {
	return c.input.Value() == "" && c.showStarters() && (c.height == 0 || len(c.cachedLines)+4 <= c.viewportHeight())
}

func (c *ChatView) showStarters() bool {
	if c.block.Kind != ChatReady || c.running || c.transcriptFocus {
		return false
	}
	for _, item := range c.items {
		if item.kind != itemNotice {
			return false
		}
	}
	return true
}

func (c *ChatView) chooseStarter(delta int) {
	if c.starterSel < 0 && delta < 0 {
		c.starterSel = len(starters)
	}
	c.starterSel = (c.starterSel + delta + len(starters)) % len(starters)
}

func (c *ChatView) resetSelection() {
	c.starterSel, c.historyPos, c.historyDraft = -1, -1, ""
	c.paletteSel, c.paletteDismissed = 0, false
}

// Reuse the sanitized user messages already on screen. No extra history file,
// tool output, or unmasked prompt is retained for recall.
func (c *ChatView) recall(delta int) bool {
	info := c.input.LineInfo()
	if delta < 0 && (c.input.Line() != 0 || info.RowOffset != 0) ||
		delta > 0 && (c.input.Line()+1 < c.input.LineCount() || info.RowOffset+1 < info.Height) {
		return false
	}
	pos := c.historyPos
	if pos == -1 {
		if delta > 0 {
			return false
		}
		pos = len(c.items)
	}
	for i := pos + delta; i >= 0 && i < len(c.items); i += delta {
		if c.items[i].kind != itemUser {
			continue
		}
		if c.historyPos == -1 {
			c.historyDraft = c.input.Value()
		}
		c.historyPos = i
		c.input.SetValue(c.items[i].text)
		c.paletteDismissed = true
		return true
	}
	if delta > 0 {
		c.input.SetValue(c.historyDraft)
		c.resetSelection()
		return true
	}
	return false
}

func (c *ChatView) startLines(cols, height int) []string {
	th := c.theme
	width := max(1, min(cols-4, 68))
	pad := strings.Repeat(" ", max(0, (cols-width)/2))
	var out []string
	add := func(row ...cellSpan) {
		out = append(out, pad+renderSpans(th, clipSpans(row, width)))
	}
	brand := "▰▰ "
	if th.Plain {
		brand = ""
	}
	add(span(brand, th.Apricot), span("CvkeHarness", th.Bold))
	if dir := SafeLine(c.statusCtx.WorkDir); dir != "" && height >= 9 {
		add(span(clipDisplay(dir, width), th.Muted))
	}
	if height >= 10 {
		out = append(out, "")
	}
	// Leave room for the change policy. Keep the list short even on wide screens.
	showHeading := height >= 8
	count := min(5, len(starters), max(1, height-len(out)-boolToInt(showHeading)-1))
	first := min(max(0, c.starterSel-count+1), len(starters)-count)
	if showHeading {
		heading := []cellSpan{span("Quick starts", th.Accent)}
		if width >= 55 {
			heading = append(heading, span("    Choose a draft or type below", th.Muted))
		}
		rangeText := fmt.Sprintf("%d–%d of %d", first+1, first+count, len(starters))
		add(lrSpans(heading, []cellSpan{span(rangeText, th.Muted)}, width)...)
	}
	for i := first; i < first+count; i++ {
		task := starters[i]
		selected := i == c.starterSel
		row := []cellSpan{ptrSpan(th, selected), span(padTo(task.title, 15), th.Bold)}
		if width >= 55 {
			row = append(row, span(clipDisplay(task.detail, width-29), th.Muted))
		}
		row = lrSpans(row, []cellSpan{span(task.command+" ", th.AccentPlain)}, width)
		if selected {
			row = selRowSpans(th, row, width)
		}
		add(row...)
	}
	if height > len(out)+1 {
		out = append(out, "")
	}
	if c.statusCtx.AutoChanges {
		add(span("! Some changes run without approval", th.WarnBold))
	} else {
		add(span("Changes require approval", th.Muted))
	}
	top := max(0, (height-len(out))/3)
	return append(make([]string, top), out...)
}

func (c *ChatView) draftLabel() string {
	if c.running && c.input.Value() != "" {
		return "Draft · send when ready"
	}
	if c.transcriptFocus {
		return "Browse"
	}
	if c.block.Kind != ChatReady {
		return ""
	}
	var label string
	if c.historyPos >= 0 {
		label = "History"
	}
	if c.input.LineCount() > 1 {
		label = fmt.Sprintf("Line %d of %d", c.input.Line()+1, c.input.LineCount())
	}
	if c.theme.Plain && c.input.Value() != "" {
		info := c.input.LineInfo()
		label = joinNonEmpty(" · ", label, fmt.Sprintf("Col %d", info.StartColumn+info.ColumnOffset+1))
	}
	return label
}

func (c *ChatView) composerHeight() int {
	if c.height < 12 {
		return 3
	}
	rows := c.input.LineCount()
	if rows < 6 {
		// Include visual wrapping so long commands can be checked before sending.
		rows = 0
		for _, line := range strings.Split(c.input.Value(), "\n") {
			rows += 1 + ansi.StringWidth(line)/max(1, c.width-8)
		}
	}
	return 2 + min(max(1, rows), 6, c.height/3)
}
