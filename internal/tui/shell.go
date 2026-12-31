// Implements the top-level Bubble Tea Shell managing tabs, status chrome, inline views, modals, and agent turns.

package tui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/provider"
)

type Options struct {
	Runner          TurnRunner
	Events          *EventBridge
	Broker          *Broker
	ApprovalSources []ApprovalSource
	Status          StatusInfo
	InitialNotices  []string
	Views           map[ViewID]View
	Theme           *Theme
	Plain           bool
	Width, Height   int
	TurnContext     context.Context
	Now             func() time.Time
	InputGuard      time.Duration
	FormatError     func(error) string
	OnTurnEnd       func() []string
	OnConfigReady   func(*config.Config) (SessionReady, error)
	StartupBlock    ChatBlock
	ConfigHash      string
}

type SessionReady struct {
	Runner  TurnRunner
	Status  StatusInfo
	Notices []string
	Apply   func() (retire func())
	Release func()
}

type Shell struct {
	opts                Options
	theme               Theme
	status              StatusInfo
	bridge              *EventBridge
	broker              *Broker
	approvals           *ApprovalsView
	nowFn               func() time.Time
	inputGuard          time.Duration
	brokerListening     bool
	views               map[ViewID]View
	viewOrder           []ViewID
	activeView          ViewID
	chat                *ChatView
	inline              InlineView
	modals              []Modal
	width, height       int
	running, cancelling bool
	turnCancel          context.CancelFunc
	saveHold            bool
	rebuilding          bool
	rebuildGen          uint64
	pendingRebuild      *rebuildReq
	rebuildSaved        *ConnectionSavedMsg
	connRev             uint64
	sessionHash         string
	pendingReload       *configEditedMsg
	reloadNote          string
	quitAfterSave       bool
}

type rebuildReq struct {
	gen  uint64
	cfg  *config.Config
	hash string
	why  string
}

type sessionRebuiltMsg struct {
	req rebuildReq
	res SessionReady
	err error
}

func New(opts Options) *Shell {
	theme := NewTheme(opts.Plain || PlainEnvironment(), nil)
	if opts.Theme != nil {
		theme = *opts.Theme
	}
	bridge := opts.Events
	if bridge == nil {
		bridge = NewEventBridge(0, 0)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	guard := opts.InputGuard
	if guard <= 0 {
		guard = DefaultInputGuard
	}
	w, h := max(opts.Width, 0), max(opts.Height, 0)
	if w == 0 {
		w = 80
	}
	if h == 0 {
		h = 24
	}
	chat := NewChatView(theme)
	for _, n := range opts.InitialNotices {
		chat.AppendNotice(n)
	}
	var sources []ApprovalSource
	if opts.Broker != nil {
		sources = append(sources, opts.Broker)
	}
	sources = append(sources, opts.ApprovalSources...)
	approvals := NewApprovalsView(theme, nowFn, sources...)
	s := &Shell{
		opts: opts, theme: theme, status: opts.Status, bridge: bridge, broker: opts.Broker,
		approvals: approvals, nowFn: nowFn, inputGuard: guard,
		viewOrder: append([]ViewID(nil), DefaultViewOrder...), activeView: ViewChat,
		chat: chat, width: w, height: h, sessionHash: opts.ConfigHash,
		views: map[ViewID]View{
			ViewChat:      chat,
			ViewApprovals: approvals,
			ViewJobs:      NewPlaceholderView(ViewJobs, "Jobs", "Jobs, Runs & Recovery. Scheduled jobs and recovery view arrives in a later build.", theme),
			ViewConfig:    NewPlaceholderView(ViewConfig, "Config", "Config & Doctor. Settings and live diagnostics view arrives in a later build.", theme),
		},
	}
	s.chat.configPath = defaultConfigPathDisplay()
	s.chat.now = nowFn
	for _, v := range opts.Views {
		s.SetView(v)
	}
	s.chat.SetBlock(opts.StartupBlock)
	switch opts.StartupBlock.Kind {
	case ChatNotConnected:
		s.status.Conn = connection.NotSetUp
	case ChatBroken:
		s.status.Conn = connection.Broken
	default:
		if s.status.Conn == connection.NotSetUp && opts.Runner != nil {
			s.status.Conn = connection.SavedNotChecked
		}
	}
	return s
}

func (s *Shell) SetView(v View) {
	if v == nil {
		return
	}
	s.views[v.ID()] = v
	if b, ok := v.(interface{ setBusyCheck(func() string) }); ok {
		b.setBusyCheck(s.busyReason)
	}
	if cv, ok := v.(*ChatView); ok && v.ID() == ViewChat {
		cv.configPath = fallback(cv.configPath, s.chat.configPath)
		s.chat = cv
	}
	if cv, ok := v.(*ConfigView); ok {
		s.chat.configPath = cv.configFileDisplay()
	}
}

func (s *Shell) Chat() *ChatView           { return s.chat }
func (s *Shell) Approvals() *ApprovalsView { return s.approvals }
func (s *Shell) Status() StatusInfo        { return s.status }
func (s *Shell) PushModal(m Modal) {
	if m != nil {
		if g, ok := m.(interface {
			armGuard(func() time.Time, time.Duration)
		}); ok {
			g.armGuard(s.nowFn, s.inputGuard)
		}
		s.modals = append(s.modals, m)
	}
}

func (s *Shell) toggleHelp() {
	if _, ok := s.inline.(*HelpView); ok {
		s.inline = nil
		return
	}
	s.inline = NewHelpView(s.theme)
}

func (s *Shell) holding() bool {
	return s.saveHold || s.rebuilding || s.pendingRebuild != nil
}

func (s *Shell) syncHold() { s.chat.SetHold(s.holding()) }

func (s *Shell) busyReason() string {
	if s.running {
		return "a turn is running; wait for it to finish or press Esc to cancel it"
	}
	if s.holding() {
		return "a save is still finishing; try again in a moment"
	}
	if s.broker != nil && len(s.broker.PendingApprovals()) > 0 {
		return "an approval is pending; approve or reject it first"
	}
	for _, m := range s.modals {
		if _, ok := m.(*ApprovalModal); ok {
			return "an approval is pending; approve or reject it first"
		}
	}
	return ""
}

func (s *Shell) rebuildSession(cfg *config.Config, hash, why string) tea.Cmd {
	if s.running {
		s.cancelTurn()
	}
	kept := s.modals[:0]
	for _, m := range s.modals {
		if am, ok := m.(*ApprovalModal); ok && am.pending.Source == "session" {
			am.finish(approval.Decision{Outcome: approval.Rejected, Note: "security policy changed; ask again"}, nil)
			continue
		}
		kept = append(kept, m)
	}
	s.modals = kept
	s.rebuildGen++
	req := rebuildReq{gen: s.rebuildGen, cfg: cfg, hash: hash, why: why}
	if s.rebuilding {
		s.pendingRebuild = &req
		s.syncHold()
		return nil
	}
	return s.startRebuild(req)
}

func (s *Shell) startRebuild(req rebuildReq) tea.Cmd {
	s.rebuilding = true
	s.syncHold()
	build := s.opts.OnConfigReady
	return func() tea.Msg {
		res, err := build(req.cfg)
		return sessionRebuiltMsg{req: req, res: res, err: err}
	}
}

func runLater(f func()) tea.Cmd {
	if f == nil {
		return nil
	}
	return func() tea.Msg {
		f()
		return nil
	}
}

func (s *Shell) applyRebuilt(m sessionRebuiltMsg) tea.Cmd {
	s.rebuilding = false
	var cmds []tea.Cmd
	if m.req.gen != s.rebuildGen {
		cmds = append(cmds, runLater(m.res.Release))
		if next := s.pendingRebuild; next != nil {
			s.pendingRebuild = nil
			cmds = append(cmds, s.startRebuild(*next))
		}
		s.syncHold()
		return tea.Batch(cmds...)
	}
	s.pendingRebuild = nil
	if m.err != nil {
		s.opts.Runner, s.sessionHash = nil, ""
		s.status.Profile, s.status.PolicyHash, s.status.Blocked = "", "", true
		s.status.Conn = connection.Broken
		s.chat.SetBlock(ChatBlock{Kind: ChatBroken, Cause: ConnectionCause(m.err)})
	} else {
		prevConn := s.status.Conn
		s.opts.Runner, s.status, s.sessionHash = m.res.Runner, m.res.Status, m.req.hash
		s.status.Conn = prevConn
		if prevConn == connection.NotSetUp || prevConn == connection.Broken {
			s.status.Conn = connection.SavedNotChecked
		}
		s.chat.SetBlock(ChatBlock{})
		s.chat.takeBlocked()
		for _, n := range m.res.Notices {
			s.chat.AppendNotice(n)
		}
		if m.req.why != "" {
			s.chat.AppendNotice(fmt.Sprintf("%s: %s (policy %s) is now enforced.", m.req.why, profileTitle(m.res.Status.Profile), fallback(shortID(m.res.Status.PolicyHash), "unknown")))
		}
		if m.res.Apply != nil {
			cmds = append(cmds, runLater(m.res.Apply()))
		}
		cmds = append(cmds, func() tea.Msg { return SessionChangedMsg{} })
	}
	if saved := s.rebuildSaved; saved != nil {
		s.rebuildSaved = nil
		cmds = append(cmds, s.finishSaved(*saved))
	}
	s.syncHold()
	return tea.Batch(cmds...)
}

type SessionChangedMsg struct{}

func (s *Shell) applySavedConnection(m ConnectionSavedMsg) tea.Cmd {
	s.saveHold = false
	switch {
	case m.Config == nil:
	case s.opts.OnConfigReady != nil:
		s.dropPendingReload()
		s.rebuildSaved = &m
		return s.rebuildSession(m.Config, m.Hash, "")
	default:
		s.sessionHash = m.Hash
		if pol, err := m.Config.EffectiveSecurity(); err == nil {
			s.status.Profile = pol.Profile
			s.status.AutoChanges = pol.RunsAllowedChanges()
		}
		if !m.Config.Models.Primary.IsZero() {
			s.status.Model = m.Config.Models.Primary.Model
		}
		s.chat.SetBlock(ChatBlock{})
	}
	s.syncHold()
	return s.finishSaved(m)
}

func (s *Shell) admitReload(m configEditedMsg) tea.Cmd {
	if s.opts.OnConfigReady == nil || m.cfg == nil {
		s.dropPendingReload()
		return nil
	}
	if m.hash != "" && m.hash == s.sessionHash && s.chat.Block().Kind == ChatReady {
		s.dropPendingReload()
		return nil
	}
	if reason := s.busyReason(); reason != "" {
		s.pendingReload = &m
		s.setReloadNote(reloadWaitsText(reason))
		return nil
	}
	s.dropPendingReload()
	return s.rebuildSession(m.cfg, m.hash, "")
}

func (s *Shell) dropPendingReload() {
	s.pendingReload = nil
	s.setReloadNote("")
}

func (s *Shell) setReloadNote(text string) {
	if cv, ok := s.views[ViewConfig].(*ConfigView); ok && (text != "" || cv.notice == s.reloadNote) {
		cv.notice = text
	}
	s.reloadNote = text
}

func reloadWaitsText(reason string) string {
	return strings.TrimSuffix(strings.TrimSuffix(waitsText(reason), " Changes are kept."), ".") + ", then reconnects Chat."
}

func (s *Shell) finishSaved(m ConnectionSavedMsg) tea.Cmd {
	var cmds []tea.Cmd
	cause := ""
	if b := s.chat.Block(); b.Kind == ChatBroken {
		cause = b.Cause
	} else {
		s.status.Conn = m.Check.State
		if m.Check.State == connection.NotSetUp {
			s.status.Conn = connection.SavedNotChecked
		}
	}
	if cv, ok := s.views[ViewConfig].(*ConfigView); ok {
		cv.connectionApplied(cause)
		cmds = append(cmds, cv.RefreshCmd(false))
	}
	return tea.Batch(cmds...)
}

func (s *Shell) PopModal() {
	if len(s.modals) > 0 {
		s.modals = s.modals[:len(s.modals)-1]
	}
}

func (s *Shell) Close() {
	if s.turnCancel != nil {
		s.turnCancel()
	}
	for _, v := range s.views {
		if c, ok := v.(interface{ shutdown() }); ok {
			c.shutdown()
		}
	}
	if s.broker != nil {
		s.broker.Close()
	}
	s.bridge.Close()
}

func (s *Shell) Init() tea.Cmd {
	var cmds []tea.Cmd
	if s.broker != nil {
		s.broker.Start()
		s.brokerListening = true
		cmds = append(cmds, s.broker.WaitCmd())
	}
	for _, id := range s.viewOrder {
		if v := s.views[id]; v != nil {
			if cmd := v.Init(); cmd != nil {
				cmds = append(cmds, cmd)
			}
		}
	}
	return tea.Batch(cmds...)
}

func (s *Shell) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	model, cmd := s.update(msg)
	if cv, ok := s.views[ViewConfig].(*ConfigView); ok && cv.conn != nil && (s.activeView != ViewConfig || s.inline != nil || len(s.modals) > 0) {
		cv.conn.dropSignIn()
	}
	if s.quitAfterSave && !s.saveInFlight() {
		s.quitAfterSave = false
		s.Close()
		return model, tea.Batch(cmd, tea.Quit)
	}
	if s.pendingReload != nil && s.busyReason() == "" {
		cmd = tea.Batch(cmd, s.admitReload(*s.pendingReload))
	}
	return model, cmd
}

const quitWaitsText = "Quits when the save finishes."

func (s *Shell) saveInFlight() bool {
	if s.saveHold {
		return true
	}
	cv, ok := s.views[ViewConfig].(*ConfigView)
	return ok && (cv.saving || (cv.conn != nil && cv.conn.saving))
}

func (s *Shell) quit() tea.Cmd {
	if !s.saveInFlight() {
		s.Close()
		return tea.Quit
	}
	s.quitAfterSave = true
	if cv, ok := s.views[ViewConfig].(*ConfigView); ok {
		if cv.conn != nil {
			cv.conn.note = quitWaitsText
		} else {
			cv.notice = quitWaitsText
		}
	}
	return nil
}

func (s *Shell) update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		if m.Width > 0 {
			s.width = m.Width
		}
		if m.Height > 0 {
			s.height = m.Height
		}
		return s, nil
	case StatusUpdateMsg:
		s.status = m.Status
		return s, nil
	case TaintUpdateMsg:
		s.status.Taint = append([]approval.TaintSource(nil), m.Sources...)
		return s, nil
	case OpenModalMsg:
		s.PushModal(m.Modal)
		return s, nil
	case CloseModalMsg:
		s.PopModal()
		return s, nil
	case OpenInlineMsg:
		s.inline = m.View
		return s, nil
	case CloseInlineMsg:
		s.inline = nil
		return s, nil
	case OpenHelpMsg:
		s.inline = NewHelpView(s.theme)
		return s, nil
	case SwitchViewMsg:
		return s, s.switchView(m.ID)
	case OpenConnectionMsg:
		cmds := []tea.Cmd{s.switchView(ViewConfig)}
		if v := s.views[ViewConfig]; v != nil {
			nv, cmd := v.Update(m)
			s.SetView(nv)
			cmds = append(cmds, cmd)
		}
		return s, tea.Batch(cmds...)
	case ConnectionSaveStartedMsg:
		if m.input == nil {
			return s, nil
		}
		if reason := s.busyReason(); reason != "" {
			return s, m.refuse(reason)
		}
		s.saveHold = true
		s.syncHold()
		return s, m.dispatch()
	case ConnectionSaveFinishedMsg:
		s.saveHold = false
		s.syncHold()
		return s, nil
	case ConnectionSavedMsg:
		s.connRev = m.Rev
		return s, s.applySavedConnection(m)
	case sessionRebuiltMsg:
		return s, s.applyRebuilt(m)
	case ConnectionStateMsg:
		if m.Rev == s.connRev && s.chat.Block().Kind != ChatBroken {
			s.status.Conn = m.State
		}
		return s, nil
	case configEditedMsg:
		return s, s.admitReload(m)
	case ConfigReloadedMsg:
		var cmds []tea.Cmd
		if s.opts.OnConfigReady != nil && m.Config != nil {
			s.dropPendingReload()
			cmds = append(cmds, s.rebuildSession(m.Config, m.Hash, "Security profile changed"))
		} else if m.Policy.Profile != "" {
			s.status.Profile, s.status.PolicyHash = m.Policy.Profile, m.Policy.Hash
			s.status.AutoChanges = m.Policy.RunsAllowedChanges()
		}
		for _, id := range s.viewOrder {
			if v := s.views[id]; v != nil {
				nv, cmd := v.Update(m)
				s.SetView(nv)
				if cmd != nil {
					cmds = append(cmds, cmd)
				}
			}
		}
		return s, tea.Batch(cmds...)
	case ApprovalRequestMsg:
		s.chat.MarkApprovalWaiting(m.Pending.Request)
		tickCmd := s.openApprovalModal(m.Pending, m.Seq)
		return s, tea.Batch(tickCmd, s.waitBrokerCmd())
	case ApprovalWithdrawnMsg:
		s.closeApprovalModal(m.Seq, m.RequestID)
		s.chat.MarkApprovalOutcome(m.RequestID, "", m.Reason)
		return s, s.waitBrokerCmd()
	case OpenApprovalMsg:
		return s, s.openApprovalModal(m.Pending, 0)
	case approvalTickMsg:
		if len(s.modals) > 0 {
			next, closed, cmd := s.modals[len(s.modals)-1].Update(m)
			if closed {
				s.PopModal()
			} else if next != nil {
				s.modals[len(s.modals)-1] = next
			}
			return s, cmd
		}
		return s, nil
	case AgentEventsMsg:
		return s.handleAgentEvents(m)
	case TurnFinishedMsg:
		return s.handleTurnFinished(m)
	case SubmitPromptMsg:
		return s.startTurn(m.Prompt, m.Prompt, agent.OriginTyped)
	case approveBlockedMsg:
		return s.approveBlocked()
	case quitRequestMsg:
		return s, s.quit()
	case tea.KeyMsg:
		if len(s.modals) > 0 {
			next, closed, cmd := s.modals[len(s.modals)-1].Update(m)
			if closed {
				s.PopModal()
			} else if next != nil {
				s.modals[len(s.modals)-1] = next
			}
			return s, cmd
		}
		if handled, cmd := s.handleGlobalKey(m); handled {
			return s, cmd
		}
		if s.inline != nil {
			ks := m.String()
			if len(ks) == 1 && ks[0] >= '1' && ks[0] <= '4' {
				return s, s.switchView(s.viewOrder[int(ks[0]-'1')])
			}
			next, closed, cmd := s.inline.Update(m)
			if closed {
				s.inline = nil
			} else if next != nil {
				s.inline = next
			}
			return s, cmd
		}
		if v := s.views[s.activeView]; v != nil {
			nv, cmd := v.Update(m)
			s.SetView(nv)
			return s, cmd
		}
		return s, nil
	}
	var cmds []tea.Cmd
	for _, id := range s.viewOrder {
		if v := s.views[id]; v != nil {
			nv, cmd := v.Update(msg)
			s.SetView(nv)
			if cmd != nil {
				cmds = append(cmds, cmd)
			}
		}
	}
	return s, tea.Batch(cmds...)
}

func (s *Shell) handleGlobalKey(k tea.KeyMsg) (bool, tea.Cmd) {
	if k.Type == tea.KeyRunes && (k.Paste || len(k.Runes) != 1) {
		return false, nil
	}
	ks := k.String()
	active := s.views[s.activeView]
	captures := s.inline == nil && active != nil && active.CapturesInput()
	switch ks {
	case "ctrl+c":
		if s.running && !s.cancelling {
			return true, s.cancelTurnWith(cancelQuitHint)
		}
		return true, s.quit()
	case "esc":
		if s.running && s.activeView == ViewChat && s.inline == nil {
			return true, s.cancelTurn()
		}
	case "left", "right":
		if k.Type == tea.KeyRunes || captures || s.inline != nil {
			return false, nil
		}
		if chat, ok := active.(*ChatView); ok && chat.mdPanEnabled() {
			return false, nil
		}
		if cv, ok := active.(*ConfigView); ok && (cv.pickerOpen || cv.conn != nil) {
			return false, nil
		}
		// Treat the three Jobs sections as adjacent stops in the arrow path.
		if j, ok := active.(*JobsView); ok && ((ks == "left" && j.section > sectionJobs) || (ks == "right" && j.section < sectionRecovery)) {
			return false, nil
		}
		fallthrough
	case "tab", "shift+tab", "shift+left", "shift+right":
		d := 1
		if ks == "shift+tab" || ks == "left" || ks == "shift+left" {
			d = -1
		}
		for i, id := range s.viewOrder {
			if id == s.activeView {
				next := s.viewOrder[(i+d+len(s.viewOrder))%len(s.viewOrder)]
				if j, ok := s.views[next].(*JobsView); ok {
					switch ks {
					case "left":
						j.section = sectionRecovery
					case "right":
						j.section = sectionJobs
					}
				}
				return true, s.switchView(next)
			}
		}
		return true, nil
	case "alt+1", "alt+2", "alt+3", "alt+4":
		return true, s.switchView(s.viewOrder[int(ks[len(ks)-1]-'1')])
	case "f1", "ctrl+/", "ctrl+_":
		s.toggleHelp()
		return true, nil
	}
	if s.inline != nil {
		return false, nil
	}
	if captures {
		return false, nil
	}
	switch ks {
	case "1", "2", "3", "4":
		return true, s.switchView(s.viewOrder[int(ks[0]-'1')])
	case "c":
		if cv, ok := active.(*ConfigView); s.activeView != ViewChat && !(ok && cv.conn != nil) {
			return true, openConnectionCmd
		}
	case "?":
		s.toggleHelp()
		return true, nil
	case "q":
		if s.activeView == ViewChat && !s.chat.transcriptFocus && s.chat.block.Kind == ChatReady {
			return false, nil
		}
		if cv, ok := active.(*ConfigView); ok && cv.pickerOpen {
			return false, nil
		}
		if !s.running {
			return true, s.quit()
		}
	}
	return false, nil
}

const approveBlockedPrompt = "The user will review the blocked action. Try it again."

func (s *Shell) approveBlocked() (tea.Model, tea.Cmd) {
	if s.running || s.chat.Block().Kind != ChatReady {
		return s, nil
	}
	if s.holding() {
		s.chat.refuseWhileHeld("/approve")
		return s, nil
	}
	id := s.chat.takeBlocked()
	allower, ok := s.opts.Runner.(BlockedCallAllower)
	if id == "" || !ok || !allower.AllowBlocked(id) {
		s.chat.AppendNotice("Nothing to approve")
		return s, nil
	}
	return s.startTurn("/approve", approveBlockedPrompt, agent.OriginApprove)
}

func (s *Shell) startTurn(shown, prompt string, origin agent.Origin) (tea.Model, tea.Cmd) {
	if s.running {
		return s, nil
	}
	if s.chat.Block().Kind != ChatReady {
		return s, nil
	}
	if s.holding() {
		s.chat.refuseWhileHeld(prompt)
		return s, nil
	}
	s.chat.AppendUser(shown)
	if s.opts.Runner == nil {
		s.chat.AppendNotice("No agent session connected.")
		return s, nil
	}
	parent := s.opts.TurnContext
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	s.running, s.cancelling, s.turnCancel = true, false, cancel
	s.bridge.ResetForTurn()
	spinCmd := s.chat.SetRunning(true, false)
	cmds := []tea.Cmd{spinCmd, s.bridge.WaitCmd()}
	if s.broker != nil {
		s.broker.Start()
		if !s.brokerListening {
			s.brokerListening = true
			cmds = append(cmds, s.broker.WaitCmd())
		}
	}
	runner, bridge := s.opts.Runner, s.bridge
	go func() {
		defer cancel()
		res, err := runner.Run(agent.WithOrigin(ctx, origin), prompt)
		bridge.Finish(res, err, runner.Taint())
	}()
	return s, tea.Batch(cmds...)
}

func (s *Shell) waitBrokerCmd() tea.Cmd {
	if s.broker == nil || s.broker.unavailableNote() != "" {
		return nil
	}
	return s.broker.WaitCmd()
}

func (s *Shell) switchView(id ViewID) tea.Cmd {
	v, ok := s.views[id]
	if !ok || v == nil {
		return nil
	}
	s.inline = nil
	s.activeView = id
	nv, cmd := v.Update(ViewFocusedMsg{ID: id})
	s.SetView(nv)
	return cmd
}

func (s *Shell) openApprovalModal(pending PendingApproval, seq uint64) tea.Cmd {
	for _, existing := range s.modals {
		if am, ok := existing.(*ApprovalModal); ok {
			if (seq != 0 && am.Seq() == seq) || (pending.ID != "" && am.RequestID() == pending.ID) {
				return nil
			}
		}
	}
	modal := newApprovalModalCmd(pending, seq, s.theme, s.nowFn, s.inputGuard, func(dec approval.Decision, err error) tea.Cmd {
		var cmd tea.Cmd
		if pending.ResolveCmd != nil {
			cmd = pending.ResolveCmd(dec, err)
		} else if pending.Resolve != nil {
			pending.Resolve(dec, err)
		}
		s.chat.MarkApprovalOutcome(pending.ID, pending.Request.Card.Action, approvalOutcomeText(dec, err))
		if errors.Is(err, approval.ErrOperatorCancelled) && pending.Source == "session" && s.running {
			s.cancelTurn()
		}
		return cmd
	})
	s.PushModal(modal)
	return modal.Init()
}

func (s *Shell) closeApprovalModal(seq uint64, reqID string) {
	kept := s.modals[:0]
	for _, m := range s.modals {
		if am, ok := m.(*ApprovalModal); ok {
			if (seq != 0 && am.Seq() == seq) || (reqID != "" && am.RequestID() == reqID) {
				continue
			}
		}
		kept = append(kept, m)
	}
	s.modals = kept
}

func approvalOutcomeText(dec approval.Decision, err error) string {
	switch {
	case errors.Is(err, approval.ErrOperatorCancelled) || dec.Outcome == approval.Cancelled:
		return "cancelled"
	case dec.Outcome == approval.Approved:
		return "approved once"
	case strings.Contains(strings.ToLower(dec.Note), "expired"):
		return "expired"
	default:
		return "rejected"
	}
}

const (
	cancelNotice   = "Cancelling turn."
	cancelQuitHint = "Cancelling turn. Press Ctrl+C again to quit."
)

func (s *Shell) cancelTurn() tea.Cmd { return s.cancelTurnWith(cancelNotice) }

func (s *Shell) cancelTurnWith(notice string) tea.Cmd {
	if !s.running || s.cancelling {
		return nil
	}
	s.cancelling = true
	if s.turnCancel != nil {
		s.turnCancel()
	}
	s.chat.AppendNotice(notice)
	s.chat.cancelText = notice
	return s.chat.SetRunning(true, true)
}

func (s *Shell) handleAgentEvents(m AgentEventsMsg) (tea.Model, tea.Cmd) {
	if m.DroppedEvents > 0 || m.DroppedBytes > 0 {
		s.chat.AppendNotice(fmt.Sprintf("display buffer trimmed under load (%d events, %d bytes)", m.DroppedEvents, m.DroppedBytes))
	}
	for _, ev := range m.Events {
		s.chat.ApplyEvent(ev)
		if ev.Kind == agent.EventToolFinished && ev.Tool != nil && ev.Tool.Taint != "" {
			if s.opts.Runner != nil {
				s.status.Taint = s.opts.Runner.Taint()
			} else if clean := SafeLine(ev.Tool.Taint); clean != "" {
				found := false
				for _, ex := range s.status.Taint {
					if ex.Label == clean {
						found = true
						break
					}
				}
				if !found {
					s.status.Taint = append(s.status.Taint, approval.TaintSource{Label: clean})
				}
			}
		}
	}
	if s.running {
		return s, s.bridge.WaitCmd()
	}
	return s, nil
}

func (s *Shell) handleTurnFinished(m TurnFinishedMsg) (tea.Model, tea.Cmd) {
	s.running, s.cancelling, s.turnCancel = false, false, nil
	if len(m.Taint) > 0 {
		s.status.Taint = append([]approval.TaintSource(nil), m.Taint...)
	} else if s.opts.Runner != nil {
		s.status.Taint = s.opts.Runner.Taint()
	}
	focusCmd := s.chat.SetRunning(false, false)
	var apiErr *provider.APIError
	switch {
	case s.chat.Block().Kind != ChatReady:
	case m.Err == nil:
		s.status.Conn = connection.Working
	case errors.As(m.Err, &apiErr) && (apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden):
		s.status.Conn = connection.Broken
	}
	if m.Err != nil {
		switch {
		case errors.Is(m.Err, context.Canceled), errors.Is(m.Err, approval.ErrOperatorCancelled):
			s.chat.AppendNotice("Turn cancelled.")
		case s.opts.FormatError != nil:
			s.chat.AppendError(s.opts.FormatError(m.Err))
		default:
			s.chat.AppendError(m.Err.Error())
		}
	}
	if s.opts.OnTurnEnd != nil {
		for _, n := range s.opts.OnTurnEnd() {
			s.chat.AppendNotice(n)
		}
	}
	return s, focusCmd
}

func (s *Shell) View() string {
	w, h := max(1, s.width), max(1, s.height)
	statusBar := RenderStatusBar(s.status, s.theme, w)
	tabLine, activeStart, activeLen := s.renderTabBar(w)
	railLine := renderSpans(s.theme, railRuleSpans(s.theme, w, activeStart, activeLen, 0))
	chromeH := (strings.Count(statusBar, "\n") + 1) + 3 // status + tab + rail + footer
	bodyH := max(1, h-chromeH)

	var body string
	if len(s.modals) > 0 {
		top := s.modals[len(s.modals)-1]
		if cs, ok := top.(interface{ setChrome(w, h int) }); ok {
			cs.setChrome(0, h-bodyH)
		}
		rendered := top.View(w, bodyH)
		dim := !s.theme.Plain
		if am, ok := top.(*ApprovalModal); ok && am.tooSmall {
			dim = false
		}
		body = placeCenterRendered(s.theme, rendered, w, bodyH, dim)
	} else if s.inline != nil {
		body = s.inline.View(w, bodyH)
	} else if v := s.views[s.activeView]; v != nil {
		if s.activeView == ViewChat {
			s.chat.SetContext(s.status, len(s.approvals.Pending()))
			if j, ok := s.views[ViewJobs].(*JobsView); ok {
				s.chat.jobsSummary = j.summary()
			}
		}
		body = v.View(w, bodyH)
	}
	// Compute footer AFTER body/modal rendering so tooSmall / clipped / scroll hints are never stale.
	footer := s.renderFooter(w)
	return clampFrame(statusBar+"\n"+tabLine+"\n"+railLine+"\n"+fitHeight(body, bodyH)+"\n"+footer, w)
}

func (s *Shell) renderTabBar(width int) (line string, activeStart, activeLen int) {
	th := s.theme
	left := []cellSpan{spanPlain("  ")}
	tabIdx := 0
	for i, id := range s.viewOrder {
		v := s.views[id]
		if v == nil {
			continue
		}
		if tabIdx > 0 {
			if th.Plain {
				left = append(left, spanPlain("  "))
			} else {
				left = append(left, spanPlain("   "))
			}
		}
		tabIdx++
		startCol := spansWidth(left)
		num := fmt.Sprintf("%d", i+1)
		name := SafeLine(v.Title())
		badge := SafeLine(v.Badge())
		active := id == s.activeView

		if th.Plain {
			txt := num + " " + name
			if badge != "" {
				txt += " (" + badge + ")"
			}
			if active {
				left = append(left, span("["+txt+"]", th.Body))
				activeStart = startCol
				activeLen = ansi.StringWidth(txt) + 2
			} else {
				left = append(left, span(txt, th.Body))
			}
			continue
		}
		if active {
			left = append(left, span(num+" ", th.AccentPlain), span(name, th.Accent))
			if badge != "" {
				left = append(left, spanPlain(" "), spanBg(" "+badge+" ", th.ChipWarn))
			}
			activeStart = startCol
			activeLen = spansWidth(left) - startCol
		} else {
			left = append(left, span(num+" ", th.Subtle), span(name, th.Muted))
			if badge != "" {
				left = append(left, spanPlain(" "), spanBg(" "+badge+" ", th.ChipMuted))
			}
		}
	}

	out := clampSpans(left, width)
	if model := SafeLine(strings.TrimSpace(s.status.Model)); model != "" {
		var right []cellSpan
		if th.Plain {
			right = []cellSpan{span(model, th.Muted), spanPlain(" ")}
		} else {
			right = []cellSpan{span("◆ ", th.AccentPlain), span(model, th.Muted), spanPlain("  ")}
		}
		if gap := width - spansWidth(left) - spansWidth(right); gap >= 2 {
			merged := make([]cellSpan, 0, len(left)+1+len(right))
			merged = append(merged, left...)
			merged = append(merged, spanPlain(strings.Repeat(" ", gap)))
			merged = append(merged, right...)
			out = clampSpans(merged, width)
		}
	}
	return clampFrame(renderSpans(th, out), width), activeStart, activeLen
}

func (s *Shell) renderFooter(width int) string {
	th := s.theme
	var hints []KeyHint
	switch {
	case len(s.modals) > 0:
		hints = s.modals[len(s.modals)-1].Hints()
	case s.inline != nil:
		hints = s.inline.Hints()
	default:
		if v := s.views[s.activeView]; v != nil {
			hints = v.Hints()
		}
	}
	usageStr := ""
	if s.activeView == ViewChat && s.inline == nil && len(s.modals) == 0 && !s.chat.useRail(width, s.chat.height) {
		usageStr = formatUsage(s.chat.Usage())
	}
	compact := width < 96
	sepText := "  "
	if th.Plain {
		sepText = " | "
	}

	layout := func(budget int) (spans []cellSpan, leftW, count int) {
		if th.Plain {
			spans = []cellSpan{spanPlain(" ")}
		} else {
			spans = []cellSpan{spanBg(" ", th.SunkenStyle)}
		}
		leftW = 1
		for _, h := range hints {
			keyTxt := h.Key
			if !th.Plain && !compact {
				keyTxt = " " + h.Key + " "
			}
			iw := ansi.StringWidth(keyTxt) + 1 + ansi.StringWidth(h.Label)
			addW := iw
			if count > 0 {
				addW += ansi.StringWidth(sepText)
			}
			if leftW+addW > budget {
				break
			}
			if count > 0 {
				if th.Plain {
					spans = append(spans, span(sepText, th.Subtle))
				} else {
					spans = append(spans, spanBg(sepText, th.SunkenMuted))
				}
			}
			if th.Plain {
				spans = append(spans, span(keyTxt, th.Key), span(" "+h.Label, th.KeyLabel))
			} else {
				spans = append(spans, spanBg(keyTxt, th.Keycap), spanBg(" "+h.Label, th.SunkenMuted))
			}
			leftW += addW
			count++
		}
		return spans, leftW, count
	}

	rightW := ansi.StringWidth(usageStr)
	if rightW > 0 {
		left, leftW, count := layout(width - rightW - 4)
		if count == len(hints) && width-leftW-rightW-1 >= 0 {
			var all []cellSpan
			all = append(all, left...)
			if th.Plain {
				all = append(all, spanPlain(strings.Repeat(" ", width-leftW-rightW-1)), span(usageStr, th.Muted), spanPlain(" "))
			} else {
				all = append(all, spanBg(strings.Repeat(" ", width-leftW-rightW-1), th.SunkenStyle), spanBg(usageStr, th.SunkenMuted), spanBg(" ", th.SunkenStyle))
			}
			return clampFrame(renderSpans(th, clampSpans(all, width)), width)
		}
	}
	left, _, _ := layout(width - 1)
	if th.Plain {
		return clampFrame(renderSpans(th, clampSpans(left, width)), width)
	}
	return clampFrame(renderSpans(th, padSpans(clampSpans(left, width), width, th.SunkenStyle, true)), width)
}

func formatUsage(u provider.Usage) string {
	if u.InputTokens == 0 && u.OutputTokens == 0 {
		return ""
	}
	return fmt.Sprintf("tokens %s in · %s out", fmtK(u.InputTokens), fmtK(u.OutputTokens))
}

func fitHeight(s string, height int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > height {
		lines = lines[:height]
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}
