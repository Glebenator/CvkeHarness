package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/provider"
)

// Options configures a Shell instance.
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
	NewOnboarding   func(Theme) *OnboardingView
	OnConfigReady   func(*config.Config) (TurnRunner, StatusInfo, []string, error)
}

// Shell is the top-level Bubble Tea model hosting the persistent status bar,
// 4-tab view switcher, active workspace view, footer, and modal stack.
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
	onboardingReturn    ViewID
	modals              []Modal
	width, height       int
	running, cancelling bool
	turnCancel          context.CancelFunc
	// sessionBlocked, when set, is why Chat refuses turns: the session
	// could not be rebuilt for the configuration now on disk.
	sessionBlocked string
}

// New constructs a Shell ready for tea.NewProgram or direct test driving.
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
		chat: chat, width: w, height: h,
		views: map[ViewID]View{
			ViewChat:      chat,
			ViewApprovals: approvals,
			ViewJobs:      NewPlaceholderView(ViewJobs, "Jobs", "Jobs, Runs & Recovery — scheduled jobs and recovery view arrives in a later build.", theme),
			ViewConfig:    NewPlaceholderView(ViewConfig, "Config", "Config & Doctor — settings and live diagnostics view arrives in a later build.", theme),
		},
	}
	for _, v := range opts.Views {
		s.SetView(v)
	}
	return s
}

// SetView replaces or registers a workspace tab view (used by S3-08 / S3-09).
func (s *Shell) SetView(v View) {
	if v == nil {
		return
	}
	s.views[v.ID()] = v
	if b, ok := v.(interface{ setBusyCheck(func() string) }); ok {
		b.setBusyCheck(s.busyReason)
	}
	if cv, ok := v.(*ChatView); ok && v.ID() == ViewChat {
		s.chat = cv
	}
}

func (s *Shell) ActiveView() ViewID        { return s.activeView }
func (s *Shell) Chat() *ChatView           { return s.chat }
func (s *Shell) Approvals() *ApprovalsView { return s.approvals }
func (s *Shell) Status() StatusInfo        { return s.status }
func (s *Shell) SetStatus(st StatusInfo)   { s.status = st }
func (s *Shell) HasModal() bool            { return len(s.modals) > 0 }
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

// busyReason says why the session cannot be replaced right now (a turn is
// running or an approval is waiting), or "" when it can.
func (s *Shell) busyReason() string {
	if s.running {
		return "a turn is running; wait for it to finish or press Esc to cancel it"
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

// rebuildSession replaces the agent session for cfg so the policy shown is
// the policy enforced. Nothing from the old session continues: a running
// turn is cancelled and open session cards are rejected first. If the
// rebuild fails, Chat stays blocked rather than running the old policy.
func (s *Shell) rebuildSession(cfg *config.Config, why string) tea.Cmd {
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
	runner, st, notices, err := s.opts.OnConfigReady(cfg)
	if err != nil {
		s.opts.Runner = nil
		s.sessionBlocked = SafeLine(err.Error())
		s.status.Profile, s.status.PolicyHash, s.status.Blocked = "", "", true
		s.chat.AppendError("Chat is blocked: " + s.sessionBlocked + ". " + sessionBlockedFix)
		return nil
	}
	s.opts.Runner, s.status, s.sessionBlocked = runner, st, ""
	for _, n := range notices {
		s.chat.AppendNotice(n)
	}
	if why != "" {
		s.chat.AppendNotice(fmt.Sprintf("%s: profile %s (policy %s) is now enforced.", why, SafeLine(string(st.Profile)), fallback(shortID(st.PolicyHash), "unknown")))
	}
	// Views holding session-bound state (the Jobs poll loop) pick up the
	// new session from this message.
	return func() tea.Msg { return SessionChangedMsg{} }
}

// sessionBlockedFix follows the cause when Chat is blocked.
const sessionBlockedFix = "After fixing it, run the setup wizard (Config, w) or restart cvkeharness tui."

// SessionChangedMsg is broadcast to views after the agent session was
// rebuilt for a new configuration.
type SessionChangedMsg struct{}

func (s *Shell) PopModal() {
	if len(s.modals) > 0 {
		s.modals = s.modals[:len(s.modals)-1]
	}
}

// Close cancels any running turn, shuts down the approval broker, and closes
// the event bridge.
func (s *Shell) Close() {
	if s.turnCancel != nil {
		s.turnCancel()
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
	case SwitchViewMsg:
		return s, s.switchView(m.ID)
	case OpenOnboardingMsg:
		if reason := s.busyReason(); reason != "" {
			s.chat.AppendNotice("The setup wizard cannot open now: " + reason + ".")
			return s, nil
		}
		var ov *OnboardingView
		if s.opts.NewOnboarding != nil {
			ov = s.opts.NewOnboarding(s.theme)
		} else {
			ov = NewOnboardingView(OnboardingOptions{Theme: s.theme, Context: s.opts.TurnContext, Now: s.nowFn})
		}
		s.onboardingReturn = s.activeView
		s.views[ViewChat] = ov
		return s, s.switchView(ViewChat)
	case OnboardingCompletedMsg:
		s.views[ViewChat] = s.chat
		s.onboardingReturn = ""
		if m.BackupPath != "" {
			s.chat.AppendNotice("Backed up previous config to " + SafeLine(m.BackupPath))
		}
		var cmds []tea.Cmd
		if s.opts.OnConfigReady != nil && m.Config != nil {
			cmds = append(cmds, s.rebuildSession(m.Config, ""))
		} else if m.Config != nil {
			if pol, err := m.Config.EffectiveSecurity(); err == nil {
				s.status.Profile = pol.Profile
			}
			if !m.Config.Models.Primary.IsZero() {
				s.status.Model = m.Config.Models.Primary.Model
			}
		}
		if cmd := s.switchView(ViewChat); cmd != nil {
			cmds = append(cmds, cmd)
		}
		if cv, ok := s.views[ViewConfig].(*ConfigView); ok {
			cmds = append(cmds, cv.RefreshCmd(true))
		}
		return s, tea.Batch(cmds...)
	case OnboardingCancelledMsg:
		s.views[ViewChat] = s.chat
		dest := s.onboardingReturn
		s.onboardingReturn = ""
		if dest == "" || dest == ViewChat {
			s.chat.AppendNotice("Setup cancelled — press 4 for Config or run `cvkeharness config init`.")
			dest = ViewChat
		}
		return s, s.switchView(dest)
	case ConfigReloadedMsg:
		var cmds []tea.Cmd
		if s.opts.OnConfigReady != nil && m.Config != nil {
			cmds = append(cmds, s.rebuildSession(m.Config, "Security profile changed"))
		} else if m.Policy.Profile != "" {
			s.status.Profile, s.status.PolicyHash = m.Policy.Profile, m.Policy.Hash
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
		return s.startTurn(m.Prompt)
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
	ks := k.String()
	active := s.views[s.activeView]
	captures := active != nil && active.CapturesInput()
	switch ks {
	case "ctrl+c":
		if s.running && !s.cancelling {
			return true, s.cancelTurnWith(cancelQuitHint)
		}
		s.Close()
		return true, tea.Quit
	case "esc":
		if s.running {
			return true, s.cancelTurn()
		}
	case "tab", "shift+tab":
		d := 1
		if ks == "shift+tab" {
			d = -1
		}
		for i, id := range s.viewOrder {
			if id == s.activeView {
				return true, s.switchView(s.viewOrder[(i+d+len(s.viewOrder))%len(s.viewOrder)])
			}
		}
		return true, nil
	case "alt+1", "alt+2", "alt+3", "alt+4":
		return true, s.switchView(s.viewOrder[int(ks[len(ks)-1]-'1')])
	case "f1":
		// F1 opens help everywhere, even while typing a draft ("?" is a
		// character there).
		s.PushModal(NewHelpModal(s.theme))
		return true, nil
	}
	if captures {
		return false, nil
	}
	switch ks {
	case "1", "2", "3", "4":
		return true, s.switchView(s.viewOrder[int(ks[0]-'1')])
	case "?":
		s.PushModal(NewHelpModal(s.theme))
		return true, nil
	case "q":
		if !s.running {
			s.Close()
			return true, tea.Quit
		}
	}
	return false, nil
}

func (s *Shell) startTurn(prompt string) (tea.Model, tea.Cmd) {
	if s.running {
		return s, nil
	}
	s.chat.AppendUser(prompt)
	if s.sessionBlocked != "" {
		// The cause was shown once when the session failed to rebuild.
		s.chat.AppendError("Chat is blocked (see above). " + sessionBlockedFix)
		return s, nil
	}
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
		res, err := runner.Run(ctx, prompt)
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

// Cancel notices: Ctrl+C is mentioned only when Ctrl+C started the cancel,
// since only then does pressing it "again" quit.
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
	if m.Err != nil {
		switch {
		case errors.Is(m.Err, context.Canceled):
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
	bodyH := max(1, h-(strings.Count(statusBar, "\n")+1)-2)
	var body string
	if len(s.modals) > 0 {
		top := s.modals[len(s.modals)-1]
		if cs, ok := top.(interface{ setChrome(w, h int) }); ok {
			cs.setChrome(0, h-bodyH)
		}
		body = lipgloss.Place(w, bodyH, lipgloss.Center, lipgloss.Center, top.View(w, bodyH))
	} else if v := s.views[s.activeView]; v != nil {
		body = v.View(w, bodyH)
	}
	return clampFrame(statusBar+"\n"+s.renderTabBar(w)+"\n"+fitHeight(body, bodyH)+"\n"+s.renderFooter(w), w)
}

func (s *Shell) renderTabBar(width int) string {
	var tabs []string
	for i, id := range s.viewOrder {
		v := s.views[id]
		if v == nil {
			continue
		}
		label := fmt.Sprintf("%d %s", i+1, SafeLine(v.Title()))
		if b := SafeLine(v.Badge()); b != "" {
			label += " (" + b + ")"
		}
		switch {
		case id == s.activeView && s.theme.Plain:
			tabs = append(tabs, "["+label+"]")
		case id == s.activeView:
			tabs = append(tabs, s.theme.AccentUL.Render(label))
		default:
			tabs = append(tabs, s.theme.Muted.Render(label))
		}
	}
	left := strings.Join(tabs, s.theme.Subtle.Render(" · "))
	if model := SafeLine(strings.TrimSpace(s.status.Model)); model != "" {
		right := s.theme.Muted.Render(model)
		if gap := width - ansi.StringWidth(left) - ansi.StringWidth(right); gap >= 2 {
			return clampFrame(left+strings.Repeat(" ", gap)+right, width)
		}
	}
	return clampFrame(left, width)
}

func (s *Shell) renderFooter(width int) string {
	var hints []KeyHint
	if len(s.modals) > 0 {
		hints = s.modals[len(s.modals)-1].Hints()
	} else if v := s.views[s.activeView]; v != nil {
		hints = v.Hints()
	}
	usageStr := formatUsage(s.chat.Usage())
	right, rightW := "", 0
	if usageStr != "" {
		right = s.theme.Muted.Render(usageStr)
		rightW = ansi.StringWidth(right)
	}
	budget := width
	if rightW > 0 && rightW+2 < width {
		budget = width - rightW - 2
	}
	sep := s.theme.Subtle.Render(" · ")
	sepW := ansi.StringWidth(sep)
	var left strings.Builder
	leftW := 0
	for _, h := range hints {
		item := s.theme.Accent.Render(h.Key) + " " + s.theme.Muted.Render(h.Label)
		iw := ansi.StringWidth(item)
		addW := iw
		if leftW > 0 {
			addW += sepW
		}
		if leftW+addW > budget {
			if leftW == 0 {
				left.WriteString(ansi.Truncate(item, budget, "…"))
				leftW = ansi.StringWidth(left.String())
			}
			break
		}
		if leftW > 0 {
			left.WriteString(sep)
		}
		left.WriteString(item)
		leftW += addW
	}
	if rightW > 0 && leftW+2+rightW <= width {
		return clampFrame(left.String()+strings.Repeat(" ", width-leftW-rightW)+right, width)
	}
	return clampFrame(left.String(), width)
}

func formatUsage(u provider.Usage) string {
	if u.InputTokens == 0 && u.OutputTokens == 0 {
		return ""
	}
	fmtN := func(n int) string {
		if n >= 1000000 {
			return fmt.Sprintf("%.1fM", float64(n)/1000000)
		}
		if n >= 1000 {
			return fmt.Sprintf("%.1fk", float64(n)/1000)
		}
		return fmt.Sprintf("%d", n)
	}
	return fmt.Sprintf("tokens %s in / %s out", fmtN(u.InputTokens), fmtN(u.OutputTokens))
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
