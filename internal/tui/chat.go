// Implements the Chat tab with message transcript, collapsible tool calls, and prompt composer.

package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textarea"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/provider"
)

const emptyStatePrompt = "Type a request and press Enter. Reads run immediately in the sandbox; anything that changes the system asks you first."

const (
	readyPlaceholder        = "Ask something… (Enter to send, Ctrl+J for newline)"
	notConnectedPlaceholder = "Connect a model to start chatting"
	brokenPlaceholder       = "Fix the connection to send"
	notConnectedText        = "Chat needs a model. Use an API key or a local LM Studio server. Approvals, Jobs and Config work without one."
	holdText                = "Waiting for the save to finish."
)

type ChatBlockKind int

const (
	ChatReady ChatBlockKind = iota
	ChatNotConnected
	ChatBroken
)

type ChatBlock struct {
	Kind  ChatBlockKind
	Cause string
}

type itemKind int

const (
	itemUser itemKind = iota
	itemAssistant
	itemTool
	itemApproval
	itemNotice
	itemError
)

type approvalRecord struct {
	reqID, action, outcome string
}

type toolRecord struct {
	callID, name, summary, confinement, decision, detail, taint string
	unapproved                                                  string
	status                                                      agent.ToolStatus
	bytes, lines                                                int
	truncated, running, expanded                                bool
}

type chatItem struct {
	kind     itemKind
	text     string
	tool     *toolRecord
	approval *approvalRecord
}

type SubmitPromptMsg struct{ Prompt string }

type ChatView struct {
	theme                            Theme
	items                            []chatItem
	toolIndices                      []int
	selectedTool, activeToolIdx      int
	input                            textarea.Model
	spin                             spinner.Model
	transcriptFocus, running, cancel bool
	cancelText                       string
	usage                            provider.Usage
	width, height, scrollOffset      int
	follow, hasNewOutput, dirty      bool
	toolLineRange                    map[int][2]int
	approvalIdx                      map[string]int
	cachedLines                      []string
	block                            ChatBlock
	configPath                       string
	hold, holdNote, editNote         bool
}

func NewChatView(theme Theme) *ChatView {
	ta := textarea.New()
	ta.ShowLineNumbers, ta.CharLimit = false, 0
	ta.SetPromptFunc(2, func(lineIdx int) string {
		if lineIdx == 0 {
			return "› "
		}
		return "  "
	})
	ta.Placeholder = readyPlaceholder
	ta.SetHeight(2)
	base := theme.Renderer.NewStyle()
	if theme.Plain {
		s := textarea.Style{Base: base, CursorLine: base, CursorLineNumber: base, EndOfBuffer: base, LineNumber: base, Placeholder: base, Prompt: base, Text: base}
		ta.FocusedStyle, ta.BlurredStyle, ta.Cursor.Style, ta.Cursor.TextStyle = s, s, base, base
		ta.Cursor.SetMode(cursor.CursorStatic)
	} else {
		ta.FocusedStyle = textarea.Style{Base: base, CursorLine: base, EndOfBuffer: base, Placeholder: theme.Muted, Prompt: theme.Accent, Text: theme.Body}
		ta.BlurredStyle = textarea.Style{Base: base, CursorLine: base, EndOfBuffer: base, Placeholder: theme.Muted, Prompt: theme.Muted, Text: theme.Muted}
		ta.Cursor.Style, ta.Cursor.TextStyle = base.Reverse(true), theme.Body
	}
	ta.Focus()
	sp := spinner.New()
	sp.Spinner, sp.Style = spinner.Dot, theme.Accent
	if theme.Plain {
		sp.Spinner = spinner.Line
	}
	return &ChatView{theme: theme, selectedTool: -1, activeToolIdx: -1, input: ta, spin: sp, follow: true, dirty: true}
}

func (c *ChatView) ID() ViewID            { return ViewChat }
func (c *ChatView) Title() string         { return "Chat" }
func (c *ChatView) Badge() string         { return "" }
func (c *ChatView) Usage() provider.Usage { return c.usage }
func (c *ChatView) CapturesInput() bool {
	return !c.transcriptFocus && c.input.Value() != ""
}

func (c *ChatView) Init() tea.Cmd {
	if c.theme.Plain {
		return nil
	}
	return textarea.Blink
}

func (c *ChatView) SetRunning(running, cancelling bool) tea.Cmd {
	c.running, c.cancel = running, cancelling
	if running {
		c.input.Blur()
		c.input.Placeholder = "Waiting for response… (Esc or Ctrl+C to cancel)"
		if cancelling {
			c.input.Placeholder = fallback(c.cancelText, "Cancelling turn.")
		}
		return c.spin.Tick
	}
	c.activeToolIdx = -1
	c.input.Placeholder = c.idlePlaceholder()
	if !c.transcriptFocus {
		return c.input.Focus()
	}
	return nil
}

func (c *ChatView) Block() ChatBlock { return c.block }

func (c *ChatView) SetHold(on bool) {
	c.hold = on
	if !on && c.holdNote {
		c.holdNote, c.dirty = false, true
	}
}

func (c *ChatView) refuseWhileHeld(prompt string) {
	if c.input.Value() == "" {
		c.input.SetValue(prompt)
	}
	c.holdNote, c.dirty = true, true
}

func (c *ChatView) editNoteText() string {
	return "Edit " + SafeLine(fallback(c.configPath, "config.yaml")) + ", then press r on the Config tab."
}

func (c *ChatView) SetBlock(b ChatBlock) {
	b.Cause = SafeLine(strings.TrimSpace(b.Cause))
	c.block, c.dirty = b, true
	if !c.running {
		c.input.Placeholder = c.idlePlaceholder()
	}
}

func (c *ChatView) idlePlaceholder() string {
	switch c.block.Kind {
	case ChatNotConnected:
		return notConnectedPlaceholder
	case ChatBroken:
		return brokenPlaceholder
	}
	return readyPlaceholder
}

func openConnectionCmd() tea.Msg { return OpenConnectionMsg{} }

type quitRequestMsg struct{}

func requestQuit() tea.Msg { return quitRequestMsg{} }

func (c *ChatView) AppendUser(text string)   { c.push(itemUser, SafeText(text)) }
func (c *ChatView) AppendNotice(text string) { c.pushTrimmed(itemNotice, text) }
func (c *ChatView) AppendError(text string)  { c.pushTrimmed(itemError, text) }

func (c *ChatView) pushTrimmed(k itemKind, text string) {
	if s := SafeLine(strings.TrimSpace(text)); s != "" {
		c.push(k, s)
	}
}

func (c *ChatView) push(k itemKind, text string) {
	c.items = append(c.items, chatItem{kind: k, text: text})
	c.markDirty()
}

func (c *ChatView) markDirty() {
	c.dirty = true
	if !c.follow {
		c.hasNewOutput = true
	}
}

func (c *ChatView) ClearDisplay() {
	c.items, c.toolIndices, c.approvalIdx = nil, nil, nil
	c.selectedTool, c.activeToolIdx, c.scrollOffset = -1, -1, 0
	c.follow, c.hasNewOutput, c.dirty = true, false, true
}

func (c *ChatView) MarkApprovalWaiting(req approval.Request) {
	c.upsertApproval(req.ID, req.Card.Action, "")
}

func (c *ChatView) MarkApprovalOutcome(reqID, action, outcome string) {
	c.upsertApproval(reqID, action, fallback(SafeLine(strings.TrimSpace(outcome)), "rejected"))
}

func (c *ChatView) upsertApproval(reqID, action, outcome string) {
	id := SafeLine(reqID)
	if id != "" && c.approvalIdx != nil {
		if idx, ok := c.approvalIdx[id]; ok && idx < len(c.items) && c.items[idx].approval != nil {
			if outcome != "" && c.items[idx].approval.outcome == "" {
				c.items[idx].approval.outcome = outcome
				c.markDirty()
			}
			return
		}
	}
	c.items = append(c.items, chatItem{kind: itemApproval, approval: &approvalRecord{reqID: id, action: fallback(SafeLine(action), "action"), outcome: outcome}})
	if id != "" {
		if c.approvalIdx == nil {
			c.approvalIdx = make(map[string]int)
		}
		c.approvalIdx[id] = len(c.items) - 1
	}
	c.markDirty()
}

func (c *ChatView) ApplyEvent(e agent.Event) {
	switch e.Kind {
	case agent.EventText:
		if delta := SafeText(e.Text); delta != "" {
			if n := len(c.items); n > 0 && c.items[n-1].kind == itemAssistant {
				c.items[n-1].text += delta
				c.markDirty()
			} else {
				c.push(itemAssistant, delta)
			}
		}
	case agent.EventToolStarted:
		if e.Tool != nil {
			rec := &toolRecord{callID: SafeLine(e.Tool.CallID), name: SafeLine(e.Tool.Name), summary: SafeLine(e.Tool.Summary), confinement: SafeLine(e.Tool.Confinement), decision: SafeLine(e.Tool.Decision), unapproved: SafeLine(e.Tool.Unapproved), running: true}
			c.appendTool(rec)
			c.activeToolIdx = len(c.items) - 1
		}
	case agent.EventToolFinished:
		if e.Tool == nil {
			return
		}
		rec := c.findTool(e.Tool.CallID, e.Tool.Name)
		if rec == nil {
			rec = &toolRecord{callID: SafeLine(e.Tool.CallID), name: SafeLine(e.Tool.Name)}
			c.appendTool(rec)
		}
		rec.summary = fallback(SafeLine(e.Tool.Summary), rec.summary)
		rec.confinement = fallback(SafeLine(e.Tool.Confinement), rec.confinement)
		rec.decision = fallback(SafeLine(e.Tool.Decision), rec.decision)
		rec.unapproved = fallback(SafeLine(e.Tool.Unapproved), rec.unapproved)
		rec.status, rec.detail = e.Tool.Status, SafeLine(e.Tool.Detail)
		rec.bytes, rec.lines, rec.truncated = e.Tool.Bytes, e.Tool.Lines, e.Tool.Truncated
		rec.taint, rec.running, c.activeToolIdx = SafeLine(e.Tool.Taint), false, -1
		c.markDirty()
	case agent.EventApprovalRequested:
		if e.Approval != nil {
			c.MarkApprovalWaiting(e.Approval.Request)
		}
	case agent.EventApprovalDecided:
		if e.Approval != nil {
			c.MarkApprovalOutcome(e.Approval.Request.ID, e.Approval.Request.Card.Action, approvalOutcomeText(e.Approval.Decision, nil))
		}
	case agent.EventUsage:
		if e.Usage != nil {
			c.usage.InputTokens += e.Usage.InputTokens
			c.usage.OutputTokens += e.Usage.OutputTokens
			c.usage.CachedInputTokens += e.Usage.CachedInputTokens
		}
	case agent.EventNotice:
		c.AppendNotice(e.Text)
	}
}

func (c *ChatView) appendTool(rec *toolRecord) {
	c.items = append(c.items, chatItem{kind: itemTool, tool: rec})
	c.toolIndices = append(c.toolIndices, len(c.items)-1)
	if c.selectedTool < 0 {
		c.selectedTool = len(c.toolIndices) - 1
	}
	c.markDirty()
}

func (c *ChatView) findTool(callID, name string) *toolRecord {
	cleanID, cleanName := SafeLine(callID), SafeLine(name)
	for i := len(c.toolIndices) - 1; i >= 0; i-- {
		if t := c.items[c.toolIndices[i]].tool; cleanID != "" && t.callID == cleanID {
			return t
		}
	}
	for i := len(c.toolIndices) - 1; i >= 0; i-- {
		if t := c.items[c.toolIndices[i]].tool; t.running && (cleanName == "" || t.name == cleanName) {
			return t
		}
	}
	return nil
}

func (c *ChatView) Hints() []KeyHint {
	if c.running {
		return []KeyHint{{Key: "Esc/Ctrl+C", Label: "cancel"}, {Key: "PgUp/Dn", Label: "scroll"}, {Key: "[/]", Label: "tools"}, {Key: "e", Label: "expand"}}
	}
	if c.transcriptFocus {
		return []KeyHint{{Key: "j/k", Label: "scroll"}, {Key: "[/]", Label: "tools"}, {Key: "Enter/e", Label: "expand"}, {Key: "G", Label: "bottom"}, {Key: "i/Esc", Label: "type"}}
	}
	switch c.block.Kind {
	case ChatNotConnected:
		return []KeyHint{{Key: "Enter", Label: "Connect a model"}, {Key: "e", Label: "Edit config.yaml"}, {Key: "Tab", Label: "Next tab"}, {Key: "F1", Label: "Help"}}
	case ChatBroken:
		return []KeyHint{{Key: "Enter", Label: "Fix connection"}, {Key: "PgUp/Dn", Label: "Scroll"}, {Key: "Tab", Label: "Next tab"}, {Key: "F1", Label: "Help"}}
	}
	return []KeyHint{{Key: "Enter", Label: "send"}, {Key: "Ctrl+J", Label: "newline"}, {Key: "PgUp/Dn", Label: "scroll"}, {Key: "Ctrl+P/N", Label: "tools"}, {Key: "Ctrl+E", Label: "expand"}, {Key: "F1", Label: "help"}}
}

func (c *ChatView) Update(msg tea.Msg) (View, tea.Cmd) {
	switch m := msg.(type) {
	case spinner.TickMsg:
		if c.running {
			var cmd tea.Cmd
			c.spin, cmd = c.spin.Update(m)
			return c, cmd
		}
		return c, nil
	case tea.KeyMsg:
		return c.handleKey(m)
	}
	if !c.running && !c.transcriptFocus {
		var cmd tea.Cmd
		c.input, cmd = c.input.Update(msg)
		return c, cmd
	}
	return c, nil
}

func (c *ChatView) handleKey(k tea.KeyMsg) (View, tea.Cmd) {
	ks := k.String()
	switch ks {
	case "pgup", "ctrl+u":
		c.scrollBy(-max(1, c.viewportHeight()/2))
		return c, nil
	case "pgdown", "ctrl+d":
		c.scrollBy(max(1, c.viewportHeight()/2))
		return c, nil
	case "end", "ctrl+g":
		c.jumpToBottom()
		return c, nil
	case "ctrl+p", "ctrl+n":
		d := 1
		if ks == "ctrl+p" {
			d = -1
		}
		c.selectToolDelta(d)
		return c, nil
	case "ctrl+e":
		c.toggleSelectedTool()
		return c, nil
	}
	if c.running && !c.transcriptFocus && (c.input.Value() != "" || (k.Type == tea.KeyRunes && len(k.Runes) > 0 && k.Runes[0] == '/')) {
		return c.typeWhileRunning(k, ks)
	}
	if c.running || c.transcriptFocus {
		switch ks {
		case "up", "k":
			c.scrollBy(-1)
		case "down", "j":
			c.scrollBy(1)
		case "g", "home":
			c.ensureLines()
			c.scrollOffset, c.follow = 0, false
		case "G":
			c.jumpToBottom()
		case "[", "]":
			d := 1
			if ks == "[" {
				d = -1
			}
			c.selectToolDelta(d)
		case "e", " ", "enter":
			c.toggleSelectedTool()
		case "i", "esc":
			if !c.running {
				c.transcriptFocus = false
				return c, c.input.Focus()
			}
		}
		return c, nil
	}
	empty := c.input.Value() == ""
	switch ks {
	case "esc":
		c.transcriptFocus = true
		c.input.Blur()
		return c, nil
	case "[", "]":
		if empty {
			d := 1
			if ks == "[" {
				d = -1
			}
			c.selectToolDelta(d)
			return c, nil
		}
	case "e":
		if empty && c.block.Kind == ChatNotConnected {
			c.editNote, c.dirty = true, true
			return c, nil
		}
		if empty && len(c.toolIndices) > 0 {
			c.toggleSelectedTool()
			return c, nil
		}
	case "ctrl+j", "alt+enter", "shift+enter":
		if c.block.Kind == ChatReady || !empty {
			c.input.InsertString("\n")
		}
		return c, nil
	case "enter":
		raw := strings.TrimSpace(c.input.Value())
		blocked := c.block.Kind != ChatReady
		if raw == "/connect" || (raw == "" && blocked) {
			c.input.Reset()
			return c, openConnectionCmd
		}
		if raw == "" {
			return c, nil
		}
		if blocked && raw != "/exit" && raw != "/quit" && raw != "/clear" {
			c.input.Reset()
			return c, nil
		}
		if c.hold && raw != "/exit" && raw != "/quit" && raw != "/clear" {
			c.holdNote, c.dirty = true, true
			return c, nil
		}
		c.input.Reset()
		if raw == "/exit" || raw == "/quit" {
			return c, requestQuit
		}
		if raw == "/clear" {
			c.ClearDisplay()
			c.AppendNotice("Cleared display (session history is kept).")
			return c, nil
		}
		c.jumpToBottom()
		return c, func() tea.Msg { return SubmitPromptMsg{Prompt: raw} }
	}
	if c.block.Kind != ChatReady && empty && !(k.Type == tea.KeyRunes && len(k.Runes) > 0 && k.Runes[0] == '/') {
		return c, nil
	}
	var cmd tea.Cmd
	c.input, cmd = c.input.Update(k)
	return c, cmd
}

func (c *ChatView) typeWhileRunning(k tea.KeyMsg, ks string) (View, tea.Cmd) {
	if ks == "enter" {
		if strings.TrimSpace(c.input.Value()) == "/connect" {
			c.input.Reset()
			c.input.Blur()
			return c, openConnectionCmd
		}
		return c, nil
	}
	var cmd tea.Cmd
	if !c.input.Focused() {
		cmd = c.input.Focus()
	}
	var next tea.Cmd
	c.input, next = c.input.Update(k)
	if c.input.Value() == "" {
		c.input.Blur()
	}
	return c, tea.Batch(cmd, next)
}

func (c *ChatView) scrollBy(delta int) {
	c.ensureLines()
	maxOff := c.maxOffset()
	c.scrollOffset = min(max(0, c.scrollOffset+delta), maxOff)
	c.follow = c.scrollOffset >= maxOff
	if c.follow {
		c.hasNewOutput = false
	}
}

func (c *ChatView) jumpToBottom() {
	c.ensureLines()
	c.scrollOffset, c.follow, c.hasNewOutput = c.maxOffset(), true, false
}

func (c *ChatView) selectToolDelta(delta int) {
	if len(c.toolIndices) == 0 {
		return
	}
	if c.selectedTool < 0 {
		c.selectedTool = len(c.toolIndices) - 1
	} else {
		c.selectedTool = min(max(0, c.selectedTool+delta), len(c.toolIndices)-1)
	}
	c.dirty = true
	c.ensureLines()
	if rng, ok := c.toolLineRange[c.toolIndices[c.selectedTool]]; ok {
		vh := c.viewportHeight()
		if rng[0] < c.scrollOffset {
			c.scrollOffset = rng[0]
		} else if rng[1] > c.scrollOffset+vh {
			c.scrollOffset = min(c.maxOffset(), rng[1]-vh)
		}
		c.follow = c.scrollOffset >= c.maxOffset()
		if c.follow {
			c.hasNewOutput = false
		}
	}
}

func (c *ChatView) toggleSelectedTool() {
	if len(c.toolIndices) == 0 {
		return
	}
	if c.selectedTool < 0 {
		c.selectedTool = len(c.toolIndices) - 1
	}
	t := c.items[c.toolIndices[c.selectedTool]].tool
	t.expanded = !t.expanded
	c.dirty = true
}

func (c *ChatView) viewportHeight() int {
	compH := 4
	if c.height < 12 {
		compH = 3
	}
	h := c.height - compH - len(c.bannerLines(c.width))
	if c.running || c.hasNewOutput || c.transcriptFocus || c.holdNote {
		h--
	}
	return max(1, h)
}

func (c *ChatView) maxOffset() int { return max(0, len(c.cachedLines)-c.viewportHeight()) }

func (c *ChatView) ensureLines() {
	if !c.dirty || c.width <= 0 {
		return
	}
	c.toolLineRange = make(map[int][2]int)
	if c.block.Kind == ChatNotConnected {
		c.cachedLines, c.dirty, c.scrollOffset = c.notConnectedLines(), false, 0
		return
	}
	if len(c.items) == 0 && c.block.Kind == ChatBroken {
		c.cachedLines, c.dirty, c.scrollOffset = []string{""}, false, 0
		return
	}
	if len(c.items) == 0 {
		lines := []string{""}
		for _, l := range wrapPlain(emptyStatePrompt, max(1, c.width-2)) {
			lines = append(lines, " "+c.theme.Muted.Render(l))
		}
		c.cachedLines, c.dirty, c.scrollOffset = lines, false, 0
		return
	}
	var lines []string
	contentW, selectedItem := max(1, c.width-2), -1
	if c.selectedTool >= 0 && c.selectedTool < len(c.toolIndices) {
		selectedItem = c.toolIndices[c.selectedTool]
	}
	for i, it := range c.items {
		if i > 0 && !(c.items[i-1].kind == itemTool && it.kind == itemTool) {
			lines = append(lines, "")
		}
		switch it.kind {
		case itemUser, itemAssistant:
			lbl := c.theme.Accent.Render("You")
			if it.kind == itemAssistant {
				lbl = c.theme.Bold.Render("Assistant")
			}
			lines = append(lines, " "+lbl)
			for _, wl := range wrapPlain(it.text, max(1, contentW-2)) {
				lines = append(lines, "   "+c.theme.Body.Render(wl))
			}
		case itemNotice, itemError:
			mark, st := "▲ ", c.theme.WarnBold
			if it.kind == itemError {
				mark, st = "✗ ", c.theme.ErrBold
			}
			for idx, wl := range wrapPlain(it.text, max(1, contentW-2)) {
				if idx > 0 {
					mark = "  "
				}
				lines = append(lines, " "+st.Render(mark+wl))
			}
		case itemApproval:
			a := it.approval
			mark, st, body := "▲ ", c.theme.WarnBold, fmt.Sprintf("Approval (%s): waiting for approval", a.action)
			if a.outcome != "" {
				body = fmt.Sprintf("Approval (%s): %s", a.action, a.outcome)
				if a.outcome == "approved once" {
					mark, st = "✓ ", c.theme.OK
				} else {
					mark, st = "✗ ", c.theme.Warn
				}
			}
			for idx, wl := range wrapPlain(body, max(1, contentW-2)) {
				if idx > 0 {
					mark = "  "
				}
				lines = append(lines, " "+st.Render(mark+wl))
			}
		case itemTool:
			start := len(lines)
			lines = append(lines, c.renderToolLines(it.tool, i == selectedItem, contentW)...)
			c.toolLineRange[i] = [2]int{start, len(lines)}
		}
	}
	c.cachedLines, c.dirty = lines, false
	if c.follow {
		c.scrollOffset, c.hasNewOutput = c.maxOffset(), false
	} else if c.scrollOffset > c.maxOffset() {
		c.scrollOffset = c.maxOffset()
	}
}

func (c *ChatView) notConnectedLines() []string {
	var content []string
	if !c.theme.Plain {
		content = append(content, "    "+c.theme.Apricot.Render("◖ ◗"), "")
	}
	content = append(content, "    "+c.theme.Bold.Render("Not connected"))
	content = append(content, wrapRows("    ", c.theme.Muted, notConnectedText, max(8, c.width-2))...)
	button := c.theme.Accent.Reverse(true).Render(" Connect a model ")
	if c.theme.Plain {
		button = "[ Connect a model ]"
	}
	content = append(content, "", clampFrame("    "+button+"   "+c.theme.Accent.Render("Edit config.yaml instead"), c.width))
	if c.editNote {
		content = append(content, "")
		content = append(content, wrapRows("    ", c.theme.Muted, c.editNoteText(), max(8, c.width-2))...)
	}
	pad := min(4, max(0, (c.viewportHeight()-len(content))/3))
	return append(make([]string, pad), content...)
}

func (c *ChatView) bannerLines(width int) []string {
	if c.block.Kind != ChatBroken || width <= 0 {
		return nil
	}
	mark, action := c.theme.ErrBold.Render("✗")+" ", c.theme.Accent.Render("Fix connection")
	if c.theme.Plain {
		mark = "error: "
	}
	markW, actionW := ansi.StringWidth(mark), ansi.StringWidth(action)
	text := "Can't connect: " + fallback(c.block.Cause, "the saved connection doesn't work")
	lines := wrapPlain(text, max(8, width-2-markW))
	out := make([]string, 0, len(lines)+2)
	for i, l := range lines {
		prefix := strings.Repeat(" ", markW)
		if i == 0 {
			prefix = mark
		}
		out = append(out, " "+prefix+c.theme.Err.Render(l))
	}
	last := out[len(out)-1]
	if ansi.StringWidth(last)+3+actionW <= width {
		out[len(out)-1] = last + "   " + action
	} else {
		out = append(out, " "+strings.Repeat(" ", markW)+action)
	}
	return append(out, "")
}

func (c *ChatView) renderToolLines(t *toolRecord, selected bool, width int) []string {
	pointer, fold := " ", "[+]"
	if selected {
		pointer = "▸"
	}
	if t.expanded {
		fold = "[-]"
	}
	header := t.name
	if t.confinement == "confined" {
		header += " (confined)"
	} else if t.confinement == "unconfined" {
		header += " (UNCONFINED)"
	}
	if t.unapproved != "" {
		header += " [" + t.unapproved + "]"
	}
	if t.summary != "" {
		header += ": " + t.summary
	}
	status, detail, st := c.formatToolOutcome(t)
	if selected {
		st = c.theme.Selected
	}
	row := joinNonEmpty(" · ", fmt.Sprintf("%s %s %s", pointer, fold, status), header, detail)
	out := []string{" " + st.Render(clipDisplay(row, max(1, width)))}
	if !t.expanded {
		return out
	}
	addKV := func(k, v string) {
		if v == "" {
			return
		}
		prefix := "     " + c.theme.Muted.Bold(true).Render(k+":") + " "
		indent := "     " + strings.Repeat(" ", len(k)+2)
		for idx, wl := range wrapPlain(v, max(8, width-6-len(k))) {
			if idx == 0 {
				out = append(out, prefix+c.theme.Body.Render(wl))
			} else {
				out = append(out, indent+c.theme.Body.Render(wl))
			}
		}
	}
	addKV("Summary", t.summary)
	addKV("Confinement", fallback(t.confinement, "n/a"))
	addKV("Decision", fallback(t.decision, "none"))
	addKV("Approval", t.unapproved)
	if !t.running {
		outcome := string(t.status)
		if t.detail != "" {
			outcome += " — " + t.detail
		}
		addKV("Outcome", outcome)
		meta := fmt.Sprintf("%d bytes, %s", t.bytes, pluralLines(t.lines))
		if t.truncated {
			meta += " (truncated)"
		}
		addKV("Output", meta)
		if t.taint != "" {
			addKV("Taint", "untrusted: "+t.taint)
		} else {
			addKV("Taint", "clean")
		}
	}
	return out
}

func (c *ChatView) formatToolOutcome(t *toolRecord) (status, detail string, st lipgloss.Style) {
	if t.running {
		return "running…", "", c.theme.Accent
	}
	lines := pluralLines(t.lines)
	if t.truncated {
		lines += " (truncated)"
	}
	if t.taint != "" {
		lines += " [untrusted: " + clipDisplay(t.taint, 40) + "]"
	}
	switch t.status {
	case agent.ToolOK:
		return "✓", lines, c.theme.OK
	case agent.ToolFailed:
		return "✗ failed", joinNonEmpty(" · ", t.detail, lines), c.theme.Err
	case agent.ToolDenied:
		return "✗ denied by policy", t.detail, c.theme.Err
	case agent.ToolRefused:
		return "✗ refused", t.detail, c.theme.Err
	case agent.ToolRejected:
		return "✗ rejected", t.detail, c.theme.Warn
	case agent.ToolDeferred:
		return "✗ skipped", "approval required", c.theme.Warn
	case agent.ToolCancelled:
		return "✗ cancelled", "", c.theme.Warn
	case agent.ToolSkipped:
		return "✗ not run", t.detail, c.theme.Warn
	case agent.ToolCrashed:
		return "✗ crashed", "outcome unknown", c.theme.Err
	default:
		return "✗ error", t.detail, c.theme.Err
	}
}

func joinNonEmpty(sep string, parts ...string) string {
	var kept []string
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, sep)
}

func fallback(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func pluralLines(n int) string {
	if n == 1 {
		return "1 line"
	}
	return fmt.Sprintf("%d lines", n)
}

func (c *ChatView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	if c.width != width || c.height != height {
		c.width, c.height, c.dirty = width, height, true
	}
	c.ensureLines()
	vh := c.viewportHeight()
	start := min(c.scrollOffset, c.maxOffset())
	visible := append(make([]string, 0, vh), c.cachedLines[start:min(len(c.cachedLines), start+vh)]...)
	for len(visible) < vh {
		visible = append(visible, "")
	}
	var sections []string
	if banner := c.bannerLines(width); len(banner) > 0 {
		sections = append(sections, strings.Join(banner, "\n"))
	}
	sections = append(sections, strings.Join(visible, "\n"))
	if c.running || c.hasNewOutput || c.transcriptFocus || c.holdNote {
		sections = append(sections, c.renderStatusRow(width))
	}
	compH := 2
	if c.height < 12 {
		compH = 1
	}
	innerW := max(4, width-2)
	c.input.SetWidth(innerW)
	c.input.SetHeight(compH)
	border := c.theme.InputBorder
	if !c.running && !c.transcriptFocus && c.block.Kind == ChatReady {
		border = c.theme.InputBorderActive
	}
	sections = append(sections, border.Width(innerW).Render(c.input.View()))
	return clampFrame(strings.Join(sections, "\n"), width)
}

func (c *ChatView) renderStatusRow(width int) string {
	var parts []string
	if c.running {
		activity := "Thinking…"
		if c.cancel {
			activity = fallback(c.cancelText, "Cancelling turn.")
		} else if c.activeToolIdx >= 0 && c.activeToolIdx < len(c.items) {
			t := c.items[c.activeToolIdx].tool
			activity = "Running " + t.name
			if t.summary != "" {
				activity += ": " + clipDisplay(t.summary, max(12, width/2))
			}
		}
		parts = append(parts, c.spin.View()+" "+c.theme.Accent.Render(activity))
	} else if c.transcriptFocus {
		parts = append(parts, c.theme.Muted.Render("Transcript focus (i or Esc to return to input)"))
	}
	if c.holdNote {
		parts = append(parts, c.theme.Muted.Render(holdText))
	}
	if c.hasNewOutput {
		parts = append(parts, c.theme.Accent.Render("↓ New output below (End / G)"))
	}
	return clampFrame(" "+strings.Join(parts, "  ·  "), width)
}
