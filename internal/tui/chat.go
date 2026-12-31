// Implements the Chat tab with 72-col reading measure, pill tool rows, inline slash command palette,
// rounded composer, welcome screen, and wide-screen context rail.

package tui

import (
	"fmt"
	"strings"
	"time"
	"unicode"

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

const (
	readyPlaceholder        = "Ask something... (/ for commands)"
	notConnectedPlaceholder = "Connect a model to start chatting"
	brokenPlaceholder       = "Fix the connection to send"
	notConnectedText        = "Use local Ollama, LM Studio or an API key. Approvals, Jobs and Config work offline."
	holdText                = "Waiting for the save to finish."

	chatRailMinCols = 116
	chatRailWidth   = 34
)

type slashCommand struct {
	cmd, desc, draft string
}

var chatSlashCommands = func() []slashCommand {
	cmds := []slashCommand{
		{cmd: "/connect", desc: "Open Config › Connection"},
		{cmd: "/help", desc: "Open keyboard shortcuts"},
		{cmd: "/clear", desc: "Clear visible transcript (history stays)"},
		{cmd: "/approvals", desc: "Switch to Approvals tab"},
		{cmd: "/approve", desc: "Review the blocked action and allow it once"},
		{cmd: "/jobs", desc: "Switch to Jobs tab"},
		{cmd: "/config", desc: "Switch to Config tab"},
	}
	for _, task := range starters {
		cmds = append(cmds, slashCommand{task.command, "Draft · " + task.title, task.prompt + " Make no changes."})
	}
	return append(cmds, slashCommand{cmd: "/exit", desc: "Quit the TUI"})
}()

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
	unapproved, review, rawID                                   string
	status                                                      agent.ToolStatus
	bytes, lines                                                int
	truncated, running, expanded                                bool
}

type chatItem struct {
	markdown *mdCache
	kind     itemKind
	text     string
	tool     *toolRecord
	approval *approvalRecord
}

type SubmitPromptMsg struct{ Prompt string }

type approveBlockedMsg struct{}

const approveHint = "Type /approve to review this action and allow it once."

type ChatView struct {
	md                                 mdView
	now                                func() time.Time
	turnStart                          time.Time
	railHidden                         bool
	theme                              Theme
	items                              []chatItem
	toolIndices                        []int
	selectedTool, activeToolIdx        int
	input                              textarea.Model
	spin                               spinner.Model
	transcriptFocus, running, cancel   bool
	cancelText                         string
	usage                              provider.Usage
	width, height, scrollOffset        int
	mainWidth                          int
	follow, hasNewOutput, dirty        bool
	toolLineRange                      map[int][2]int
	approvalIdx                        map[string]int
	cachedLines                        []string
	block                              ChatBlock
	configPath                         string
	hold, holdNote, editNote           bool
	paletteSel, starterSel, historyPos int
	historyDraft                       string
	editSelected, toolSelected         bool
	jobsSummary                        string
	blocked                            *toolRecord
	paletteDismissed                   bool
	statusCtx                          StatusInfo
	pendingApprovals                   int
}

func NewChatView(theme Theme) *ChatView {
	ta := textarea.New()
	ta.ShowLineNumbers, ta.CharLimit = false, 0
	ta.SetPromptFunc(3, func(lineIdx int) string {
		if lineIdx == 0 {
			return " › "
		}
		return "   "
	})
	ta.Placeholder = readyPlaceholder
	ta.SetHeight(2)
	base := theme.Renderer.NewStyle()
	if theme.Plain {
		s := textarea.Style{Base: base, CursorLine: base, CursorLineNumber: base, EndOfBuffer: base, LineNumber: base, Placeholder: base, Prompt: base, Text: base}
		ta.FocusedStyle, ta.BlurredStyle, ta.Cursor.Style, ta.Cursor.TextStyle = s, s, base, base
		ta.Cursor.SetMode(cursor.CursorStatic)
	} else {
		surf := base.Background(theme.Surface)
		sunk := base.Background(theme.Sunken)
		ta.FocusedStyle = textarea.Style{
			Base:        surf,
			CursorLine:  surf,
			EndOfBuffer: surf,
			Placeholder: theme.Muted.Background(theme.Surface),
			Prompt:      theme.Accent.Background(theme.Surface),
			Text:        theme.Body.Background(theme.Surface),
		}
		ta.BlurredStyle = textarea.Style{
			Base:        sunk,
			CursorLine:  sunk,
			EndOfBuffer: sunk,
			Placeholder: theme.Muted.Background(theme.Sunken),
			Prompt:      theme.Muted.Background(theme.Sunken),
			Text:        theme.Muted.Background(theme.Sunken),
		}
		ta.Cursor.Style, ta.Cursor.TextStyle = base.Reverse(true), theme.Body.Background(theme.Surface)
	}
	ta.Focus()
	sp := spinner.New()
	sp.Spinner, sp.Style = spinner.Dot, theme.AccentPlain
	if theme.Plain {
		sp.Spinner = spinner.Line
	}
	return &ChatView{theme: theme, now: time.Now, selectedTool: -1, activeToolIdx: -1, starterSel: -1, historyPos: -1, input: ta, spin: sp, follow: true, dirty: true}
}

func (c *ChatView) ID() ViewID            { return ViewChat }
func (c *ChatView) Title() string         { return "Chat" }
func (c *ChatView) Badge() string         { return "" }
func (c *ChatView) Usage() provider.Usage { return c.usage }
func (c *ChatView) CapturesInput() bool {
	return !c.transcriptFocus && c.input.Value() != ""
}

// SetContext supplies live shell status and approval count for the composer model label and wide context rail.
func (c *ChatView) SetContext(st StatusInfo, pendingCount int) {
	c.statusCtx = st
	c.pendingApprovals = pendingCount
}

func (c *ChatView) Init() tea.Cmd {
	if c.theme.Plain {
		return nil
	}
	return textarea.Blink
}

func (c *ChatView) SetRunning(running, cancelling bool) tea.Cmd {
	if running && !c.running {
		c.turnStart = c.now()
	}
	if running != c.running {
		c.dirty = true
	}
	c.running, c.cancel = running, cancelling
	if running {
		c.input.Blur()
		c.input.Placeholder = "Draft a follow-up while I work..."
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
	c.editSelected, c.starterSel = false, -1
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
func openHelpCmd() tea.Msg       { return OpenHelpMsg{} }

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
	c.md = mdView{}
	c.cachedLines = nil
	c.resetSelection()
	c.toolSelected = false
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
				it := &c.items[n-1]
				it.text += delta
				if c.running && !c.dirty && it.markdown != nil && it.markdown.streaming && c.now().Sub(it.markdown.at) < markdownInterval {
					c.md.pending = true
				} else {
					c.markDirty()
				}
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
		rec.review, rec.rawID = SafeLine(e.Tool.Review), e.Tool.CallID
		if rec.status == agent.ToolBlocked && rec.rawID != "" {
			c.blocked = rec
		}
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

func (c *ChatView) takeBlocked() string {
	if c.blocked == nil {
		return ""
	}
	id := c.blocked.rawID
	c.blocked, c.dirty = nil, true
	return id
}

func (c *ChatView) slashMatches(input string) []slashCommand {
	if !strings.HasPrefix(input, "/") {
		return nil
	}
	for _, r := range input {
		if unicode.IsSpace(r) {
			return nil
		}
	}
	q := strings.ToLower(input)
	var out []slashCommand
	for _, cmd := range chatSlashCommands {
		if strings.HasPrefix(cmd.cmd, q) && (c.block.Kind == ChatReady || (cmd.draft == "" && cmd.cmd != "/approve")) {
			out = append(out, cmd)
		}
	}
	return out
}

func (c *ChatView) paletteOpen() bool {
	return !c.running && !c.transcriptFocus && !c.paletteDismissed && len(c.slashMatches(c.input.Value())) > 0
}

func (c *ChatView) Hints() []KeyHint {
	switch {
	case c.paletteOpen():
		label := "Open"
		matches := c.slashMatches(c.input.Value())
		if matches[clampIdx(c.paletteSel, len(matches))].draft != "" {
			label = "Draft"
		}
		return []KeyHint{{"↑↓", "Choose"}, {"Enter", label}, {"Esc", "Dismiss"}}
	case c.running && c.input.Value() != "":
		return []KeyHint{{"Esc", "Cancel turn"}, {"Ctrl+J", "Newline"}, {"Tab", "Tabs"}}
	case c.running:
		return []KeyHint{{"Esc", "Cancel turn"}, {"↑↓", "Scroll"}, {"[ ]", "Tools"}, {"Ctrl+E", "Expand"}}
	case c.transcriptFocus:
		if !c.theme.Plain {
			return c.mdHints()
		}
		return []KeyHint{{"↑↓", "Scroll"}, {"←→", "Tabs"}, {"Esc", "Type"}, {"[ ]", "Tools"}, {"Enter", "Expand"}, {"G", "Bottom"}}
	case c.block.Kind == ChatNotConnected:
		if c.editSelected {
			return []KeyHint{{"Enter", "Show path"}, {"↑↓", "Choose"}, {"←→", "Tabs"}, {"?", "Help"}}
		}
		return []KeyHint{{"Enter", "Connect a model"}, {"e", "Edit config.yaml"}, {"↑↓", "Choose"}, {"←→", "Tabs"}, {"?", "Help"}}
	case c.block.Kind == ChatBroken:
		return []KeyHint{{"Enter", "Fix connection"}, {"←→", "Tabs"}, {"/", "Commands"}, {"?", "Help"}}
	case c.input.Value() != "":
		return []KeyHint{{"Enter", "Send"}, {"Ctrl+J", "Newline"}, {"Esc", "Browse"}, {"Tab", "Tabs"}, {"/help", "Help"}}
	case c.canStart():
		return []KeyHint{{"↑↓", "Choose"}, {"Enter", "Draft"}, {"←→", "Tabs"}, {"/", "Commands"}, {"?", "Help"}}
	default:
		return []KeyHint{{"↑↓", "History"}, {"←→", "Tabs"}, {"Esc", "Browse"}, {"/", "Commands"}, {"?", "Help"}}
	}
}

func (c *ChatView) Update(msg tea.Msg) (View, tea.Cmd) {
	switch m := msg.(type) {
	case mdNotice:
		if c.transcriptFocus {
			c.md.note = string(m)
		}
		return c, nil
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
	if c.input.Focused() && !c.transcriptFocus {
		var cmd tea.Cmd
		c.input, cmd = c.input.Update(msg)
		return c, cmd
	}
	return c, nil
}

func (c *ChatView) submitCommandOrPrompt(raw string) (View, tea.Cmd) {
	blocked := c.block.Kind != ChatReady
	if raw == "/connect" || (raw == "" && blocked) {
		c.input.Reset()
		c.resetSelection()
		return c, openConnectionCmd
	}
	if raw == "" {
		return c, nil
	}
	if blocked && raw != "/exit" && raw != "/quit" && raw != "/clear" && raw != "/help" && raw != "/approvals" && raw != "/jobs" && raw != "/config" {
		c.input.Reset()
		c.resetSelection()
		return c, nil
	}
	if c.hold && raw != "/exit" && raw != "/quit" && raw != "/clear" && raw != "/help" {
		c.holdNote, c.dirty = true, true
		return c, nil
	}
	c.input.Reset()
	c.resetSelection()
	c.toolSelected = false
	for _, action := range chatSlashCommands {
		if raw == action.cmd && action.draft != "" {
			c.input.SetValue(action.draft)
			return c, nil
		}
	}
	switch raw {
	case "/exit", "/quit":
		return c, requestQuit
	case "/help":
		return c, openHelpCmd
	case "/approvals":
		return c, func() tea.Msg { return SwitchViewMsg{ID: ViewApprovals} }
	case "/approve":
		c.jumpToBottom()
		return c, func() tea.Msg { return approveBlockedMsg{} }
	case "/jobs":
		return c, func() tea.Msg { return SwitchViewMsg{ID: ViewJobs} }
	case "/config":
		return c, func() tea.Msg { return SwitchViewMsg{ID: ViewConfig} }
	case "/clear":
		c.ClearDisplay()
		c.AppendNotice("Cleared the display. Session history is kept.")
		return c, nil
	}
	c.jumpToBottom()
	return c, func() tea.Msg { return SubmitPromptMsg{Prompt: raw} }
}

func (c *ChatView) handleKey(k tea.KeyMsg) (View, tea.Cmd) {
	ks := k.String()
	if k.Type == tea.KeyRunes && (len(k.Runes) != 1 || k.Paste) {
		ks = ""
	}
	switch ks {
	case "ctrl+b":
		if c.input.Value() == "" || c.transcriptFocus {
			c.railHidden = !c.railHidden
			return c, nil
		}
	case "pgup", "ctrl+u":
		c.scrollBy(-max(1, c.viewportHeight()/2))
		return c, nil
	case "pgdown", "ctrl+d":
		c.scrollBy(max(1, c.viewportHeight()/2))
		return c, nil
	case "end":
		if !c.transcriptFocus && c.input.Value() != "" {
			var cmd tea.Cmd
			c.input, cmd = c.input.Update(k)
			return c, cmd
		}
		c.jumpToBottom()
		return c, nil
	case "ctrl+g":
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
	if c.running && !c.transcriptFocus && (c.input.Value() != "" || (k.Type == tea.KeyRunes && ks != "[" && ks != "]")) {
		return c.typeWhileRunning(k, ks)
	}
	if c.running || c.transcriptFocus {
		if c.transcriptFocus && !c.theme.Plain && !c.running {
			if ok, cmd := c.mdKey(ks); ok {
				return c, cmd
			}
		}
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
				c.md.resetFocus()
				c.transcriptFocus, c.dirty = false, true
				return c, c.input.Focus()
			}
		}
		return c, nil
	}

	// Inline slash palette intercepts navigation and Enter when open.
	if c.paletteOpen() {
		matches := c.slashMatches(c.input.Value())
		sel := clampIdx(c.paletteSel, len(matches))
		switch ks {
		case "up":
			c.paletteSel = (sel + len(matches) - 1) % len(matches)
			return c, nil
		case "down":
			c.paletteSel = (sel + 1) % len(matches)
			return c, nil
		case "esc":
			c.paletteDismissed = true
			return c, nil
		case "enter":
			raw := strings.TrimSpace(c.input.Value())
			chosen := matches[sel].cmd
			for _, m := range matches {
				if m.cmd == raw {
					chosen = m.cmd
					break
				}
			}
			return c.submitCommandOrPrompt(chosen)
		}
	}

	empty := c.input.Value() == ""
	switch ks {
	case "up", "down":
		delta := 1
		if ks == "up" {
			delta = -1
		}
		switch {
		case c.canStart():
			c.chooseStarter(delta)
			return c, nil
		case empty && c.block.Kind == ChatNotConnected:
			c.editSelected, c.dirty = !c.editSelected, true
			return c, nil
		case c.block.Kind == ChatReady && c.recall(delta):
			return c, nil
		}
	case "esc":
		if c.starterSel >= 0 || c.editSelected {
			c.starterSel, c.editSelected, c.dirty = -1, false, true
			return c, nil
		}
		c.transcriptFocus, c.dirty = true, true
		c.input.Blur()
		return c, nil
	case "[", "]":
		if empty && len(c.toolIndices) > 0 {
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
		if empty && c.toolSelected {
			c.toggleSelectedTool()
			return c, nil
		}
	case "ctrl+j", "alt+enter", "shift+enter":
		if c.block.Kind == ChatReady || !empty {
			c.resetSelection()
			c.input.InsertString("\n")
		}
		return c, nil
	case "enter":
		if c.canStart() {
			return c.submitCommandOrPrompt(starters[max(0, c.starterSel)].command)
		}
		if empty && c.block.Kind == ChatNotConnected && c.editSelected {
			c.editNote, c.dirty = true, true
			return c, nil
		}
		return c.submitCommandOrPrompt(strings.TrimSpace(c.input.Value()))
	}
	if c.block.Kind != ChatReady && empty && !(k.Type == tea.KeyRunes && len(k.Runes) > 0 && k.Runes[0] == '/') {
		return c, nil
	}
	prevVal := c.input.Value()
	var cmd tea.Cmd
	c.input, cmd = c.input.Update(k)
	if c.input.Value() != prevVal {
		c.resetSelection()
		c.toolSelected = false
	}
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
	if ks == "ctrl+j" || ks == "alt+enter" || ks == "shift+enter" {
		c.input.InsertString("\n")
		return c, cmd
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
	c.md.resetFocus()
	if c.selectedTool < 0 {
		c.selectedTool = len(c.toolIndices) - 1
	} else {
		c.selectedTool = min(max(0, c.selectedTool+delta), len(c.toolIndices)-1)
	}
	c.dirty, c.toolSelected = true, true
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
	c.selectToolDelta(0)
}

func (c *ChatView) useRail(width, height int) bool {
	return !c.railHidden && width >= chatRailMinCols && height >= 18 && c.block.Kind != ChatNotConnected
}

func (c *ChatView) activeMainWidth() int {
	if c.mainWidth > 0 {
		return c.mainWidth
	}
	return max(1, c.width)
}

func (c *ChatView) paletteHeight(cols, bannerLen int) int {
	if !c.paletteOpen() {
		return 0
	}
	matches := c.slashMatches(c.input.Value())
	if len(matches) == 0 {
		return 0
	}
	compH := c.composerHeight()
	maxRows := max(1, min(6, len(matches), c.height-compH-bannerLen-5))
	return maxRows + 2
}

func (c *ChatView) viewportHeight() int {
	cols := c.activeMainWidth()
	compH := c.composerHeight()
	bannerLen := len(c.bannerLines(cols))
	palLen := c.paletteHeight(cols, bannerLen)
	h := c.height - compH - bannerLen - palLen
	if c.running || c.hasNewOutput || c.transcriptFocus || c.holdNote {
		h--
	}
	return max(1, h)
}

func (c *ChatView) maxOffset() int { return max(0, len(c.cachedLines)-c.viewportHeight()) }

func (c *ChatView) ensureLines() {
	cols := c.activeMainWidth()
	if cols <= 0 {
		return
	}
	if !c.dirty {
		if !c.md.pending {
			return
		}
		// Spinner frames flush a throttled tail even if the stream pauses.
		if cache := c.items[len(c.items)-1].markdown; cache != nil && c.now().Sub(cache.at) < markdownInterval {
			return
		}
		c.markDirty()
	}
	th := c.theme
	measure := max(16, min(cols-6, 72))
	c.toolLineRange = make(map[int][2]int)
	c.md.targets, c.md.pending = c.md.targets[:0], false

	if c.block.Kind == ChatNotConnected {
		c.cachedLines, c.dirty, c.scrollOffset = c.notConnectedLines(cols), false, 0
		return
	}
	if len(c.items) == 0 && c.block.Kind == ChatBroken {
		c.cachedLines, c.dirty, c.scrollOffset = []string{""}, false, 0
		return
	}
	if len(c.items) == 0 {
		c.cachedLines, c.dirty, c.scrollOffset = nil, false, 0
		return
	}

	var lines []string
	selectedItem := -1
	if c.md.focus == nil && (c.toolSelected || c.transcriptFocus) && c.selectedTool >= 0 && c.selectedTool < len(c.toolIndices) {
		selectedItem = c.toolIndices[c.selectedTool]
	}
	for i, it := range c.items {
		if i > 0 && !(c.items[i-1].kind == itemTool && it.kind == itemTool) {
			lines = append(lines, "")
		}
		switch it.kind {
		case itemUser:
			wrapped := wrapPlain(it.text, measure)
			if th.Plain {
				lines = append(lines, "  You")
				for _, wl := range wrapped {
					lines = append(lines, "    "+wl)
				}
			} else {
				maxW := 12
				for _, wl := range wrapped {
					if w := ansi.StringWidth(wl); w > maxW {
						maxW = w
					}
				}
				boxW := min(max(16, cols-4), max(24, min(measure+4, maxW+4)))
				hdr := fillRowSpans(th, []cellSpan{spanPlain("  "), span("You", th.MutedBold)}, boxW, th.Surface)
				lines = append(lines, "  "+renderSpans(th, hdr))
				for _, wl := range wrapped {
					row := fillRowSpans(th, []cellSpan{spanPlain("  "), span(wl, th.Body)}, boxW, th.Surface)
					lines = append(lines, "  "+renderSpans(th, row))
				}
			}
		case itemAssistant:
			if th.Plain {
				lines = append(lines, "  Assistant")
			} else {
				lines = append(lines, "  "+th.Accent.Render("◆ ")+th.Bold.Render("Assistant"))
			}
			lines = c.appendAnswer(lines, i, measure)
		case itemNotice, itemError:
			isErr := it.kind == itemError
			mark, markSt, textSt := "▲ ", th.WarnBold, th.Body
			if isErr {
				mark, markSt, textSt = "✗ ", th.ErrBold, th.Err
			}
			if th.Plain {
				if isErr {
					mark = "error: "
				} else {
					mark = "warning: "
				}
			}
			ind := "  " + strings.Repeat(" ", ansi.StringWidth(mark))
			for idx, wl := range wrapPlain(it.text, measure) {
				if idx == 0 {
					lines = append(lines, "  "+markSt.Render(mark)+textSt.Render(wl))
				} else {
					lines = append(lines, ind+textSt.Render(wl))
				}
			}
		case itemApproval:
			a := it.approval
			mark, markSt := "▲ ", th.WarnBold
			if th.Plain {
				mark = "warning: "
			}
			text := "Waiting for approval: " + a.action
			tail := ""
			if a.outcome == "" {
				tail = th.Muted.Render(" · ") + th.AccentPlain.Render("Open card")
			} else if a.outcome == "approved once" {
				mark, markSt = "✓ ", th.OKBold
				if th.Plain {
					mark = "ok: "
				}
				text = "Approved once: " + a.action
			} else {
				mark, markSt = "✗ ", th.WarnBold
				if th.Plain {
					mark = "warning: "
				}
				text = capFirst(a.outcome) + ": " + a.action
			}
			lines = append(lines, clampFrame("  "+markSt.Render(mark)+th.Body.Render(text)+tail, cols))
		case itemTool:
			start := len(lines)
			lines = append(lines, c.renderToolLines(it.tool, i == selectedItem, cols)...)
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

func (c *ChatView) notConnectedLines(cols int) []string {
	th := c.theme
	blockW := max(16, min(cols-4, 58))
	pad := strings.Repeat(" ", max(2, (cols-blockW)/2))
	var content [][]cellSpan
	if !th.Plain {
		content = append(content,
			[]cellSpan{spanPlain(pad), span("▰▰", th.Apricot), spanPlain("  "), span("CvkeHarness", th.Bold)},
			[]cellSpan{spanPlain(pad), span("    Work with projects, services and hosts", th.Muted)},
			nil,
		)
	}
	content = append(content, []cellSpan{spanPlain(pad), span("Connect a model to start", th.Bold)})
	content = append(content, wrapSpanRows(pad, th.Muted, notConnectedText, len(pad)+blockW)...)
	content = append(content, nil)

	for i, label := range []string{"Connect a model", "Edit config.yaml"} {
		selected := c.editSelected == (i == 1)
		row := []cellSpan{ptrSpan(th, selected), span(label, th.Body)}
		if selected {
			row = selRowSpans(th, lrSpans(row, []cellSpan{span("Enter ", th.Accent)}, blockW), blockW)
		}
		content = append(content, append([]cellSpan{spanPlain(pad)}, row...))
	}

	if c.editNote {
		content = append(content, nil)
		content = append(content, wrapSpanRows(pad, th.Muted, c.editNoteText(), len(pad)+blockW)...)
	}

	vh := c.viewportHeight()
	padTop := max(0, int(float64(vh-len(content))*0.42))
	out := make([]string, 0, padTop+len(content))
	for range padTop {
		out = append(out, "")
	}
	for _, r := range content {
		out = append(out, clampFrame(renderSpans(th, r), cols))
	}
	return out
}

func (c *ChatView) bannerLines(cols int) []string {
	if c.block.Kind != ChatBroken || cols <= 0 {
		return nil
	}
	th := c.theme
	mark := "✗ "
	var action []cellSpan
	if th.Plain {
		mark = "error: "
		action = []cellSpan{btnSpan(th, "Fix connection", false)}
	} else {
		action = []cellSpan{spanBg("Fix connection", th.BannerAct)}
	}
	text := "Can't connect: " + fallback(c.block.Cause, "the saved connection doesn't work")
	aw := spansWidth(action)
	room := cols - 2 - ansi.StringWidth(mark) - aw - 4
	wrapped := wrapPlain(text, max(12, room))
	out := make([]string, 0, len(wrapped)+1)
	for i, l := range wrapped {
		m := strings.Repeat(" ", ansi.StringWidth(mark))
		if i == 0 {
			m = mark
		}
		left := []cellSpan{spanPlain(" "), spanBg(m, th.BannerDangerIcon), spanBg(l, th.BannerDanger)}
		row := left
		if i == len(wrapped)-1 {
			right := append(append([]cellSpan(nil), action...), spanBg(" ", th.BannerDanger))
			row = lrSpans(left, right, cols)
		}
		out = append(out, clampFrame(renderSpans(th, fillRowSpans(th, row, cols, th.ErrSubtle)), cols))
	}
	return append(out, "")
}

func (c *ChatView) renderPalette(cols, bannerLen int) []string {
	if !c.paletteOpen() {
		return nil
	}
	th := c.theme
	matches := c.slashMatches(c.input.Value())
	if len(matches) == 0 {
		return nil
	}
	sel := clampIdx(c.paletteSel, len(matches))
	c.paletteSel = sel
	compH := c.composerHeight()
	maxRows := max(1, min(6, len(matches), c.height-compH-bannerLen-5))
	start := min(max(0, sel-maxRows+1), max(0, len(matches)-maxRows))
	boxW := max(20, min(cols-4, 64))
	inner := boxW - 2

	h, tl, tr, bl, br, v := "─", "╭", "╮", "╰", "╯", "│"
	if th.Plain {
		h, tl, tr, bl, br, v = "-", "+", "+", "+", "+", "|"
	}
	cnt := fmt.Sprintf(" %d of %d ", sel+1, len(matches))
	ttl := " Commands "
	dash := max(1, inner-1-ansi.StringWidth(ttl)-ansi.StringWidth(cnt)-1)

	out := make([]string, 0, maxRows+2)
	top := []cellSpan{
		spanPlain("  "),
		span(tl+h, th.BorderControl),
		span(ttl, th.MutedBold),
		span(strings.Repeat(h, dash), th.BorderControl),
		span(cnt, th.Muted),
		span(h+tr, th.BorderControl),
	}
	out = append(out, clampFrame(renderSpans(th, top), cols))

	for i := start; i < start+maxRows; i++ {
		m := matches[i]
		isSel := i == sel
		cmdSt, descSt := th.Body, th.Muted
		if isSel {
			cmdSt, descSt = th.Accent, th.Body
		}
		row := []cellSpan{spanPlain(" "), ptrSpan(th, isSel), span(padTo(m.cmd, 13), cmdSt), span(m.desc, descSt)}
		var body []cellSpan
		if th.Plain {
			body = padSpans(clipSpans(row, inner), inner, lipgloss.Style{}, false)
		} else {
			bg := th.Surface
			if isSel {
				bg = th.SelBg
			}
			body = fillRowSpans(th, clipSpans(row, inner), inner, bg)
		}
		line := make([]cellSpan, 0, len(body)+3)
		line = append(line, spanPlain("  "), span(v, th.BorderControl))
		line = append(line, body...)
		line = append(line, span(v, th.BorderControl))
		out = append(out, clampFrame(renderSpans(th, line), cols))
	}
	bot := []cellSpan{spanPlain("  "), span(bl+strings.Repeat(h, inner)+br, th.BorderControl)}
	out = append(out, clampFrame(renderSpans(th, bot), cols))
	return out
}

type toolOutcomeInfo struct {
	glyph     string
	word      string
	style     lipgloss.Style
	pillStyle lipgloss.Style
}

func (c *ChatView) toolOutcome(t *toolRecord) toolOutcomeInfo {
	th := c.theme
	if t.running {
		return toolOutcomeInfo{glyph: strings.TrimSpace(c.spin.View()), word: "running", style: th.AccentPlain, pillStyle: th.ChipNeutral}
	}
	switch t.status {
	case agent.ToolOK:
		return toolOutcomeInfo{glyph: "✓", word: "", style: th.OK, pillStyle: th.ChipOK}
	case agent.ToolFailed:
		w := "failed"
		if t.detail != "" {
			w += ": " + t.detail
		}
		return toolOutcomeInfo{glyph: "✗", word: w, style: th.Err, pillStyle: th.ChipDanger}
	case agent.ToolDenied:
		return toolOutcomeInfo{glyph: "✗", word: "denied by policy", style: th.Err, pillStyle: th.ChipDanger}
	case agent.ToolBlocked:
		return toolOutcomeInfo{glyph: "✗", word: "blocked", style: th.Warn, pillStyle: th.ChipWarn}
	case agent.ToolRefused:
		return toolOutcomeInfo{glyph: "✗", word: "refused", style: th.Err, pillStyle: th.ChipDanger}
	case agent.ToolRejected:
		return toolOutcomeInfo{glyph: "✗", word: "rejected", style: th.Warn, pillStyle: th.ChipWarn}
	case agent.ToolDeferred:
		return toolOutcomeInfo{glyph: "✗", word: "skipped, approval required", style: th.Warn, pillStyle: th.ChipWarn}
	case agent.ToolCancelled:
		return toolOutcomeInfo{glyph: "✗", word: "cancelled", style: th.Warn, pillStyle: th.ChipWarn}
	case agent.ToolSkipped:
		return toolOutcomeInfo{glyph: "✗", word: "not run", style: th.Warn, pillStyle: th.ChipWarn}
	case agent.ToolCrashed:
		return toolOutcomeInfo{glyph: "✗", word: "crashed, outcome unknown", style: th.Err, pillStyle: th.ChipDanger}
	default:
		return toolOutcomeInfo{glyph: "✗", word: "error", style: th.Err, pillStyle: th.ChipDanger}
	}
}

func (t *toolRecord) ran() bool {
	return t.running || t.status == agent.ToolOK || t.status == agent.ToolFailed
}

func (t *toolRecord) note() string {
	where := ""
	if t.ran() && (t.confinement == "project sandbox with network" || (t.confinement == "project sandbox" && t.review != "")) {
		where = t.confinement
	}
	return joinNonEmpty(" · ", where, t.review)
}

func (c *ChatView) renderToolLines(t *toolRecord, selected bool, cols int) []string {
	th := c.theme
	o := c.toolOutcome(t)
	lead := spanPlain("  ")
	if selected && th.Plain {
		lead = span("> ", th.Body)
	}
	foldGlyph := "▸ "
	if t.expanded {
		foldGlyph = "▾ "
	}
	foldSt := th.Subtle
	if selected {
		foldSt = th.Accent
	}
	var pill cellSpan
	if th.Plain {
		pill = span(o.glyph+" ", o.style)
	} else {
		pill = spanBg(" "+o.glyph+" ", o.pillStyle)
	}

	var right []cellSpan
	if t.taint != "" {
		if th.Plain {
			right = append(right, span("warning: untrusted", th.Warn))
		} else {
			right = append(right, spanBg(" ▲ untrusted ", th.ChipWarn))
		}
	}
	if t.confinement == "unconfined" {
		if len(right) > 0 {
			right = append(right, spanPlain(" "))
		}
		if th.Plain {
			right = append(right, span("unconfined", th.Warn))
		} else {
			right = append(right, spanBg(" unconfined ", th.ChipWarn))
		}
	} else if t.confinement == "confined" {
		if len(right) > 0 {
			right = append(right, span(" · ", th.Subtle))
		}
		right = append(right, span("confined", th.Subtle))
	} else if t.confinement == "project sandbox" && t.review == "" && t.ran() {
		if len(right) > 0 {
			right = append(right, span(" · ", th.Subtle))
		}
		right = append(right, span(t.confinement, th.Subtle))
	}
	if !t.running && t.lines > 0 {
		if len(right) > 0 {
			right = append(right, span(" · ", th.Subtle))
		}
		txt := pluralLines(t.lines)
		if t.truncated {
			txt += ", truncated"
		}
		right = append(right, span(txt, th.Muted))
	}

	left := []cellSpan{lead, span(foldGlyph, foldSt), pill, spanPlain(" "), span(t.name, th.Bold)}
	var wordSpans []cellSpan
	if o.word != "" {
		wordSpans = []cellSpan{span(" · "+o.word, o.style)}
	}
	if t.summary != "" {
		// Ensure status word (e.g. "· refused") is never clipped off by a long summary or right metadata.
		rightReserve := 0
		if rw := spansWidth(right); rw > 0 {
			rightReserve = rw + 2
		}
		budget := cols - 2 - spansWidth(left) - 2 - spansWidth(wordSpans) - rightReserve
		if budget < 6 {
			// Drop right reserve if needed so summary + status word fit cleanly.
			budget = max(4, cols-2-spansWidth(left)-2-spansWidth(wordSpans))
		}
		sum := t.summary
		if len(wordSpans) > 0 && ansi.StringWidth(sum) > budget {
			sum = clipDisplay(sum, budget)
		}
		left = append(left, spanPlain("  "), span(sum, th.Muted))
	}
	if len(wordSpans) > 0 {
		left = append(left, wordSpans...)
	}

	row := lrSpans(left, right, max(1, cols-2))
	if selected && !th.Plain {
		row = selRowSpans(th, row, cols)
	}
	out := []string{clampFrame(renderSpans(th, row), cols)}
	addNote := func(text string, st lipgloss.Style) {
		for _, r := range wrapSpanRows("      ", st, text, max(16, min(cols-2, 78))) {
			out = append(out, clampFrame(renderSpans(th, r), cols))
		}
	}
	if note := t.note(); note != "" {
		addNote(note, th.Muted)
	}
	if t == c.blocked && !c.running {
		addNote(approveHint, th.Body)
	}
	if !t.expanded {
		return out
	}

	cardInnerW := max(20, min(cols-8, 76))
	var kvLines [][]cellSpan
	add := func(k, v string, st lipgloss.Style) {
		if v == "" {
			return
		}
		kvLines = append(kvLines, kvSpans(th, "", k, 13, v, st, cardInnerW, kvOpts{})...)
	}
	add("Summary", t.summary, th.Body)
	confSt := th.Body
	if t.confinement == "unconfined" {
		confSt = th.Warn
	}
	add("Confinement", fallback(t.confinement, "n/a"), confSt)
	add("Decision", fallback(t.decision, "none"), th.Body)
	add("Approval", t.unapproved, th.Body)
	add("Review", t.review, th.Body)
	if !t.running {
		outcome := string(t.status)
		if outcome == "" {
			outcome = "ok"
		}
		if t.detail != "" {
			outcome += ": " + t.detail
		}
		add("Outcome", outcome, o.style)
		meta := fmt.Sprintf("%d bytes · %s", t.bytes, pluralLines(t.lines))
		if t.truncated {
			meta += ", truncated"
		}
		add("Output", meta, th.Body)
		if t.taint != "" {
			add("Taint", "untrusted: "+t.taint, th.Warn)
		} else {
			add("Taint", "clean", th.Muted)
		}
	}
	box := renderSpanBox(th, kvLines, cardInnerW, boxRounded, th.Border, 1, 0, th.Surface)
	for _, r := range box {
		indented := append([]cellSpan{spanPlain("    ")}, r...)
		out = append(out, clampFrame(renderSpans(th, clampSpans(indented, cols)), cols))
	}
	return out
}

func (c *ChatView) renderRail(height int) []string {
	th := c.theme
	st := c.statusCtx
	t := st.Target
	env := envDisplayInfo(t.Environment, t.Verified)
	sbx := st.Sandbox
	innerW := chatRailWidth - 3
	const labelW = 11

	var out [][]cellSpan
	head := func(text string) {
		out = append(out, titledRuleSpans(th, text, "", innerW, 0, th.Accent))
	}
	kv := func(label string, val []cellSpan) {
		row := append([]cellSpan{span(padTo(label, labelW), th.Muted)}, val...)
		out = append(out, clipSpans(row, innerW))
	}
	dot := func(tone string) []cellSpan {
		if th.Plain {
			return nil
		}
		switch tone {
		case "ok":
			return []cellSpan{span("● ", th.OK)}
		case "warn":
			return []cellSpan{span("● ", th.Warn)}
		case "danger":
			return []cellSpan{span("● ", th.Err)}
		default:
			return []cellSpan{span("○ ", th.Subtle)}
		}
	}

	head("Session")
	if st.AutoChanges {
		kv("Changes", []cellSpan{span("Auto when allowed", th.WarnBold)})
	}
	targetTxt := fallback(SafeLine(strings.TrimSpace(t.Host)), "localhost")
	if t.Local {
		targetTxt = "this machine"
	}
	kv("Target", []cellSpan{span(targetTxt, th.Bold)})
	if env.prod {
		if th.Plain {
			kv("Env", []cellSpan{span("Production", th.Body)})
		} else {
			kv("Env", []cellSpan{spanBg(" Production ", th.ChipDanger)})
		}
	} else {
		envSt := th.Muted
		if env.set {
			envSt = th.Body
		}
		kv("Env", []cellSpan{span(env.text, envSt)})
	}
	mech := SafeLine(strings.TrimSpace(sbx.Mechanism))
	if strings.EqualFold(mech, "seatbelt") {
		mech = "Seatbelt"
	} else if mech != "" {
		mech = capFirst(mech)
	}
	if sbx.Available {
		lbl := "On"
		if mech != "" {
			lbl += " · " + mech
		}
		kv("Sandbox", append(dot("ok"), span(lbl, th.Body)))
	} else {
		kv("Sandbox", append(dot("warn"), span("Off", th.Warn)))
	}
	kv("Profile", []cellSpan{span(profileTitle(st.Profile), th.Body)})
	if h := shortID(st.PolicyHash); h != "" {
		kv("Policy", []cellSpan{span(h, th.Muted)})
	}

	var toolCount, denied, failed, toolTaints int
	for _, idx := range c.toolIndices {
		tl := c.items[idx].tool
		toolCount++
		if tl.taint != "" {
			toolTaints++
		}
		switch tl.status {
		case agent.ToolDenied, agent.ToolRefused, agent.ToolRejected, agent.ToolBlocked:
			denied++
		default:
			if !tl.running && tl.status != "" && tl.status != agent.ToolOK {
				failed++
			}
		}
	}
	taintN := len(st.Taint)
	if taintN == 0 {
		taintN = toolTaints
	}
	out = append(out, nil)
	head("Activity")
	if c.jobsSummary != "" {
		st := th.Body
		if c.jobsSummary == "Daemon stopped" || c.jobsSummary == "Unavailable" {
			st = th.Warn
		}
		kv("Scheduler", []cellSpan{span(c.jobsSummary, st)})
	}
	callUnit := " calls"
	if toolCount == 1 {
		callUnit = " call"
	}
	kv("Tools", []cellSpan{span(itoa(toolCount), th.Bold), span(callUnit, th.Muted)})
	if denied > 0 {
		kv("Denied", []cellSpan{span(itoa(denied), th.Err)})
	}
	if failed > 0 {
		kv("Failed", []cellSpan{span(itoa(failed), th.Warn)})
	}
	if taintN > 0 {
		srcTxt := fmt.Sprintf("%d sources", taintN)
		if taintN == 1 {
			srcTxt = "1 source"
		}
		kv("Taint", append(dot("warn"), span(srcTxt, th.Warn)))
	} else {
		kv("Taint", append(dot("muted"), span("Clean", th.Muted)))
	}
	if c.pendingApprovals > 0 {
		arrow := " ›"
		if th.Plain {
			arrow = " >"
		}
		kv("Approvals", append(dot("warn"), span(fmt.Sprintf("%d pending", c.pendingApprovals), th.Body), span(arrow, th.AccentPlain)))
	} else {
		kv("Approvals", append(dot("muted"), span("None pending", th.Muted)))
	}

	out = append(out, nil)
	head("Tokens")
	kv("In", []cellSpan{span(fmtK(c.usage.InputTokens), th.Body)})
	kv("Out", []cellSpan{span(fmtK(c.usage.OutputTokens), th.Body)})

	v := "│"
	if th.Plain {
		v = "|"
	}
	fitted := fitSpanHeight(out, height)
	lines := make([]string, height)
	for i, r := range fitted {
		clamped := clampSpans(r, innerW)
		padW := max(0, innerW-spansWidth(clamped))
		row := make([]cellSpan, 0, len(clamped)+4)
		row = append(row, span(v, th.Border), spanPlain(" "))
		row = append(row, clamped...)
		if padW > 0 {
			row = append(row, spanPlain(strings.Repeat(" ", padW)))
		}
		row = append(row, spanPlain(" "))
		lines[i] = clampFrame(renderSpans(th, row), chatRailWidth)
	}
	return lines
}

func (c *ChatView) renderComposer(cols int) []string {
	th := c.theme
	compInnerH := c.composerHeight() - 2
	innerW := max(4, cols-4)
	active := (!c.running || c.input.Value() != "") && !c.transcriptFocus && c.block.Kind == ChatReady
	borderSt := th.Border
	fillBg := th.Sunken
	if active {
		borderSt = th.AccentBorder
		fillBg = th.Surface
	}

	c.input.SetWidth(max(1, innerW-1))
	if c.input.Height() != compInnerH || c.input.Value() != "" {
		c.input.SetHeight(compInnerH)
		// Resizing a Bubbles viewport doesn't reposition the cursor on its own.
		c.input, _ = c.input.Update(nil)
	}
	if !c.running && !c.transcriptFocus {
		if !c.input.Focused() {
			c.input.Focus()
		}
	} else if c.input.Focused() && !c.running {
		c.input.Blur()
	}

	rawLines := strings.Split(c.input.View(), "\n")
	for len(rawLines) < compInnerH {
		rawLines = append(rawLines, "")
	}
	if len(rawLines) > compInnerH {
		rawLines = rawLines[:compInnerH]
	}

	ch := boxChars(boxRounded, th.Plain)
	out := make([]string, 0, compInnerH+2)
	top := " " + borderSt.Render(ch.tl+strings.Repeat(ch.h, innerW)+ch.tr)
	out = append(out, clampFrame(top, cols))

	fillSt := th.Renderer.NewStyle()
	if !th.Plain {
		fillSt = fillSt.Background(fillBg)
	}
	for _, rl := range rawLines {
		rl = clampFrame(rl, innerW)
		padW := max(0, innerW-ansi.StringWidth(rl))
		padStr := ""
		if padW > 0 {
			if th.Plain {
				padStr = strings.Repeat(" ", padW)
			} else {
				padStr = fillSt.Render(strings.Repeat(" ", padW))
			}
		}
		row := " " + borderSt.Render(ch.v) + rl + padStr + borderSt.Render(ch.v)
		out = append(out, clampFrame(row, cols))
	}

	bot := " " + borderSt.Render(ch.bl+strings.Repeat(ch.h, innerW)+ch.br)
	if label := c.draftLabel(); label != "" && ansi.StringWidth(label)+4 < innerW {
		bot = " " + borderSt.Render(ch.bl+ch.h) + th.Muted.Render(" "+label+" ") + borderSt.Render(strings.Repeat(ch.h, innerW-3-ansi.StringWidth(label))+ch.br)
	}
	out = append(out, clampFrame(bot, cols))
	return out
}

func (c *ChatView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	rail := c.useRail(width, height)
	mainW := width
	if rail {
		mainW = width - chatRailWidth
	}
	if c.width != width || c.height != height || c.mainWidth != mainW {
		c.width, c.height, c.mainWidth, c.dirty = width, height, mainW, true
	}
	c.ensureLines()

	banner := c.bannerLines(mainW)
	palette := c.renderPalette(mainW, len(banner))
	hasStatus := c.running || c.hasNewOutput || c.transcriptFocus || c.holdNote
	compH := c.composerHeight()
	upperH := max(1, height-compH)
	vh := max(1, upperH-len(banner)-len(palette)-boolToInt(hasStatus))

	maxOff := max(0, len(c.cachedLines)-vh)
	if c.follow {
		c.scrollOffset, c.hasNewOutput = maxOff, false
	} else {
		c.scrollOffset = min(max(0, c.scrollOffset), maxOff)
	}
	start := c.scrollOffset
	visible := append(make([]string, 0, vh), c.cachedLines[start:min(len(c.cachedLines), start+vh)]...)
	if c.showStarters() && c.input.Value() == "" && vh-len(visible) >= 4 {
		visible = append(visible, c.startLines(mainW, vh-len(visible))...)
	}
	for len(visible) < vh {
		visible = append(visible, "")
	}

	upper := make([]string, 0, upperH)
	upper = append(upper, banner...)
	upper = append(upper, visible...)
	if hasStatus {
		upper = append(upper, c.renderStatusRow(mainW))
	}
	upper = append(upper, palette...)
	for len(upper) < upperH {
		upper = append(upper, "")
	}
	if len(upper) > upperH {
		upper = upper[:upperH]
	}

	if rail {
		railLines := c.renderRail(upperH)
		merged := make([]string, upperH)
		for i := range upperH {
			left := clampFrame(upper[i], mainW)
			pad := max(0, mainW-ansi.StringWidth(left))
			merged[i] = clampFrame(left+strings.Repeat(" ", pad)+railLines[i], width)
		}
		upper = merged
	}

	comp := c.renderComposer(width)
	all := make([]string, 0, height)
	all = append(all, upper...)
	all = append(all, comp...)
	if len(all) > height {
		all = all[:height]
	}
	for len(all) < height {
		all = append(all, "")
	}
	return clampFrame(strings.Join(all, "\n"), width)
}

func (c *ChatView) renderStatusRow(width int) string {
	th := c.theme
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
		elapsed := max(0, int(c.now().Sub(c.turnStart).Seconds()))
		parts = append(parts, c.spin.View()+" "+th.AccentPlain.Render(activity)+th.Muted.Render(fmt.Sprintf("  %d:%02d", elapsed/60, elapsed%60)))
	} else if c.transcriptFocus {
		parts = append(parts, th.Muted.Render(c.mdStatus()))
	}
	if c.holdNote {
		parts = append(parts, th.Muted.Render(holdText))
	}
	if c.hasNewOutput {
		parts = append(parts, th.AccentPlain.Render("↓ New output below (Ctrl+G)"))
	}
	return clampFrame("  "+strings.Join(parts, th.Subtle.Render("  ·  ")), width)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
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
