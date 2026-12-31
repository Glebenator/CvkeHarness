// Implements the Jobs, Runs & Recovery tab with sub-tabs, breaker meter, manifest preview,
// inline Recovery Inspect view, and SQLite-backed JobsBackend.

package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/recovery"
	"github.com/glebenator/cvkeharness/scheduler"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

const DefaultJobsPollInterval = 5 * time.Second

type JobItem struct {
	scheduler.Job
}

type BlockedItem struct {
	Approval              scheduler.Approval
	JobName, PolicyReason string
	CreatedAt             time.Time
	PolicyChanged         bool
}

type RecoveryItem struct {
	Record    recovery.OperationRecord
	PathCount int
}

type JobsSnapshot struct {
	DaemonRunning, RecoveryConfigured bool
	ActiveLeases, QueueDepth          int
	CurrentPolicyHash, RecoveryNote   string
	Jobs                              []JobItem
	Blocked                           []BlockedItem
	Recovery                          []RecoveryItem
}

type JobsBackend interface {
	Poll(ctx context.Context) (JobsSnapshot, error)
	SetEnabled(ctx context.Context, jobID string, enabled bool) error
	RunNow(ctx context.Context, jobID string) (string, error)
	DecideApproval(ctx context.Context, approvalID string, decision approval.Decision) error
	InspectRecovery(ctx context.Context, opID string) (recovery.Operation, error)
	RecoverOperation(ctx context.Context, op recovery.Operation, dec approval.Decision) (recovery.Operation, string, error)
}

type JobsOptions struct {
	Backend      JobsBackend
	Theme        Theme
	Now          func() time.Time
	Context      context.Context
	PollInterval time.Duration
	Target       approval.Target
}

type jobsSection int

const (
	sectionJobs jobsSection = iota
	sectionBlocked
	sectionRecovery
)

type (
	jobsPollTickMsg   struct{ gen uint64 }
	jobsPollResultMsg struct {
		snap JobsSnapshot
		err  error
		gen  uint64
	}
	jobsActionResultMsg struct {
		notice string
		err    error
		repoll bool
	}
	jobsRecoveryLoadedMsg struct {
		op      recovery.Operation
		recover bool
		err     error
	}
)

type JobsView struct {
	backend                        JobsBackend
	theme                          Theme
	nowFn                          func() time.Time
	ctx                            context.Context
	pollInterval                   time.Duration
	target                         approval.Target
	snap                           JobsSnapshot
	loaded                         bool
	loadErr                        string
	schedulerErr                   string
	notice                         string
	section                        jobsSection
	sel                            [3]int
	gen                            uint64
	pollCtx                        context.Context
	cancelPoll                     context.CancelFunc
	inFlight, pollAgain, needStart bool
}

func NewJobsView(opts JobsOptions) *JobsView {
	now, ctx, iv := opts.Now, opts.Context, opts.PollInterval
	if now == nil {
		now = time.Now
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if iv == 0 {
		iv = DefaultJobsPollInterval
	}
	v := &JobsView{backend: opts.Backend, theme: opts.Theme, nowFn: now, ctx: ctx, pollInterval: iv, target: opts.Target}
	v.pollCtx, v.cancelPoll = context.WithCancel(ctx)
	return v
}

func (v *JobsView) ID() ViewID          { return ViewJobs }
func (v *JobsView) Title() string       { return "Jobs" }
func (v *JobsView) Badge() string       { return "" }
func (v *JobsView) CapturesInput() bool { return false }

func (v *JobsView) SetBackend(b JobsBackend, target approval.Target) {
	v.cancelPoll()
	v.backend, v.target = b, target
	v.gen++
	v.inFlight, v.pollAgain, v.needStart = false, false, b != nil
	v.pollCtx, v.cancelPoll = context.WithCancel(v.ctx)
}

func (v *JobsView) SetSchedulerError(err error) {
	v.schedulerErr = ""
	if err != nil {
		v.schedulerErr = SafeLine(err.Error())
	}
}

func (v *JobsView) Init() tea.Cmd { return v.startLoop() }

func (v *JobsView) startLoop() tea.Cmd {
	v.needStart = false
	if v.backend == nil {
		return nil
	}
	return tea.Batch(v.pollCmd(), v.tickCmd())
}

func (v *JobsView) tickCmd() tea.Cmd {
	if v.pollInterval <= 0 || v.backend == nil {
		return nil
	}
	gen := v.gen
	return tea.Tick(v.pollInterval, func(time.Time) tea.Msg { return jobsPollTickMsg{gen} })
}

func (v *JobsView) pollCmd() tea.Cmd {
	if v.backend == nil {
		return nil
	}
	if v.inFlight {
		v.pollAgain = true
		return nil
	}
	v.inFlight = true
	b, ctx, gen := v.backend, v.pollCtx, v.gen
	return func() tea.Msg { s, err := b.Poll(ctx); return jobsPollResultMsg{s, err, gen} }
}

func (v *JobsView) PendingApprovals() []PendingApproval {
	if v.schedulerErr != "" {
		return nil
	}
	out := make([]PendingApproval, len(v.snap.Blocked))
	for i, b := range v.snap.Blocked {
		out[i] = v.pendingForBlocked(b)
	}
	return out
}

func (v *JobsView) pendingForBlocked(b BlockedItem) PendingApproval {
	src, reason := "scheduled", ""
	if name := SafeLine(strings.TrimSpace(b.JobName)); name != "" {
		src = "job:" + name
	}
	if b.PolicyChanged {
		reason = fallback(SafeLine(strings.TrimSpace(b.PolicyReason)), "security policy changed. Run the job again for a fresh review")
	}
	id, backend, ctx := b.Approval.Request.ID, v.backend, v.ctx
	return PendingApproval{
		ID: id, Source: src, Request: b.Approval.Request, BlockedReason: reason,
		ResolveCmd: func(dec approval.Decision, err error) tea.Cmd {
			if backend == nil || errors.Is(err, approval.ErrOperatorCancelled) || dec.Outcome == approval.Cancelled {
				return nil
			}
			if reason != "" && dec.Outcome == approval.Approved {
				return func() tea.Msg { return jobsActionResultMsg{err: errors.New(reason), repoll: true} }
			}
			return func() tea.Msg {
				if derr := backend.DecideApproval(ctx, id, dec); derr != nil {
					return jobsActionResultMsg{err: derr, repoll: true}
				}
				return jobsActionResultMsg{notice: map[bool]string{true: "Approved once; run queued for replay.", false: "Rejected scheduled approval."}[dec.Outcome == approval.Approved], repoll: true}
			}
		},
	}
}

func (v *JobsView) summary() string {
	switch {
	case v.loadErr != "" || v.schedulerErr != "":
		return "Unavailable"
	case !v.loaded:
		return ""
	case !v.snap.DaemonRunning:
		return "Daemon stopped"
	default:
		return fmt.Sprintf("%d jobs · %d queued", len(v.snap.Jobs), v.snap.QueueDepth)
	}
}

func (v *JobsView) Hints() []KeyHint {
	h := []KeyHint{{"←→", "Navigate"}}
	switch {
	case v.section == sectionJobs && len(v.snap.Jobs) > 0:
		v.clampSelection()
		action := "Resume"
		if v.snap.Jobs[v.sel[0]].Enabled {
			action = "Pause"
		}
		h = append(h, KeyHint{"↑↓", "Select"}, KeyHint{"Enter", "Run job now"}, KeyHint{"p", action})
	case v.section == sectionBlocked && len(v.snap.Blocked) > 0:
		h = append(h, KeyHint{"↑↓", "Select"}, KeyHint{"Enter", "Open card"})
	case v.section == sectionRecovery && len(v.snap.Recovery) > 0:
		h = append(h, KeyHint{"↑↓", "Select"}, KeyHint{"Enter", "Inspect"}, KeyHint{"R", "Restore"})
	}
	return append(h, KeyHint{"r", "Refresh"}, KeyHint{"?", "Help"})
}

func (v *JobsView) Update(msg tea.Msg) (View, tea.Cmd) {
	if v.needStart {
		start := v.startLoop()
		next, cmd := v.update(msg)
		return next, tea.Batch(start, cmd)
	}
	return v.update(msg)
}

func (v *JobsView) update(msg tea.Msg) (View, tea.Cmd) {
	switch m := msg.(type) {
	case ViewFocusedMsg:
		if m.ID == ViewJobs {
			return v, v.pollCmd()
		}
	case jobsPollTickMsg:
		if m.gen != v.gen {
			return v, nil
		}
		return v, tea.Batch(v.pollCmd(), v.tickCmd())
	case jobsPollResultMsg:
		if m.gen != v.gen {
			return v, nil
		}
		v.inFlight = false
		if m.err != nil {
			v.loadErr = SafeLine(m.err.Error())
		} else {
			v.snap, v.loaded, v.loadErr = m.snap, true, ""
			v.clampSelection()
		}
		if v.pollAgain {
			v.pollAgain = false
			return v, v.pollCmd()
		}
	case jobsActionResultMsg:
		if m.err != nil {
			v.notice = "Error: " + SafeLine(m.err.Error())
			if m.notice != "" {
				v.notice += " " + SafeLine(m.notice)
			}
		} else if m.notice != "" {
			v.notice = SafeLine(m.notice)
		}
		if m.repoll {
			return v, v.pollCmd()
		}
	case jobsRecoveryLoadedMsg:
		if m.err != nil {
			v.notice = "Error: " + SafeLine(m.err.Error())
			return v, nil
		}
		if !m.recover {
			op := m.op
			inspect := &RecoveryInspectView{
				op:    op,
				theme: v.theme,
				onRecover: func() tea.Cmd {
					p := v.pendingForRecovery(op)
					return func() tea.Msg { return OpenApprovalMsg{Pending: p} }
				},
			}
			return v, func() tea.Msg { return OpenInlineMsg{View: inspect} }
		}
		p := v.pendingForRecovery(m.op)
		return v, func() tea.Msg { return OpenApprovalMsg{Pending: p} }
	case tea.KeyMsg:
		return v.handleKey(m.String())
	}
	return v, nil
}

func (v *JobsView) handleKey(ks string) (View, tea.Cmd) {
	switch ks {
	case "r":
		v.notice = ""
		return v, v.pollCmd()
	case "right", "l", "s":
		v.section = (v.section + 1) % 3
	case "left", "h":
		v.section = (v.section + 2) % 3
	case "up", "k":
		v.sel[v.section]--
		v.clampSelection()
	case "down", "j":
		v.sel[v.section]++
		v.clampSelection()
	default:
		v.clampSelection()
		switch v.section {
		case sectionJobs:
			if len(v.snap.Jobs) == 0 || v.backend == nil {
				return v, nil
			}
			job, b, ctx := v.snap.Jobs[v.sel[0]], v.backend, v.ctx
			name := SafeLine(job.Name)
			if ks == "p" {
				next := !job.Enabled
				return v, func() tea.Msg {
					if err := b.SetEnabled(ctx, job.ID, next); err != nil {
						return jobsActionResultMsg{err: err, repoll: true}
					}
					return jobsActionResultMsg{notice: map[bool]string{true: "Resumed ", false: "Paused "}[next] + name + ".", repoll: true}
				}
			}
			if ks == "x" || ks == "enter" {
				lines := []string{
					"Queues an immediate run of " + name + ". The schedule stays as it is.",
					"",
					"Schedule  " + formatSchedulePlain(job.Schedule),
					"Prompt    " + cardLine(job.Prompt, 140),
				}
				modal := NewConfirmModal("Run job now?", lines, "Run job now", v.theme, func() tea.Cmd {
					return func() tea.Msg {
						runID, err := b.RunNow(ctx, job.ID)
						if err != nil {
							return jobsActionResultMsg{err: err, repoll: true}
						}
						return jobsActionResultMsg{notice: fmt.Sprintf("Queued %s (run %s).", name, shortID(runID)), repoll: true}
					}
				})
				return v, func() tea.Msg { return OpenModalMsg{Modal: modal} }
			}
		case sectionBlocked:
			if (ks == "enter" || ks == " " || ks == "o") && len(v.snap.Blocked) > 0 {
				p := v.pendingForBlocked(v.snap.Blocked[v.sel[1]])
				return v, func() tea.Msg { return OpenApprovalMsg{Pending: p} }
			}
		case sectionRecovery:
			if (ks == "i" || ks == "enter" || ks == "R") && len(v.snap.Recovery) > 0 && v.backend != nil {
				id, rec, b, ctx := v.snap.Recovery[v.sel[2]].Record.ID, ks == "R", v.backend, v.ctx
				return v, func() tea.Msg { op, err := b.InspectRecovery(ctx, id); return jobsRecoveryLoadedMsg{op, rec, err} }
			}
		}
	}
	return v, nil
}

func (v *JobsView) pendingForRecovery(op recovery.Operation) PendingApproval {
	card := tools.RecoveryCard(recoveryToolAction("recover", op), op)
	host := strings.TrimSpace(v.target.Host)
	if host == "" {
		host, _ = os.Hostname()
	}
	card.Target = approval.Target{Host: host, Environment: v.target.Environment, Verified: v.target.Verified}
	card.Tier = max(card.Tier, approval.Tier1)
	card.Summary += " · digest " + shortID(op.Digest)
	if card.SalientTarget == "" {
		card.SalientTarget = approval.SalientTarget(card)
	}
	card.Tier = approval.EffectiveTier(card)
	req := approval.Request{ID: "recover-" + shortID(op.ID), Card: card, Reason: "operator recovery action", ExpiresAt: v.nowFn().Add(5 * time.Minute)}
	b, ctx := v.backend, v.ctx
	return PendingApproval{
		ID: req.ID, Source: "recovery", Request: req,
		ResolveCmd: func(dec approval.Decision, err error) tea.Cmd {
			if b == nil || err != nil || dec.Outcome != approval.Approved {
				return nil
			}
			return func() tea.Msg {
				res, warning, rerr := b.RecoverOperation(ctx, op, dec)
				if rerr != nil {
					return jobsActionResultMsg{notice: warning, err: rerr, repoll: true}
				}
				return jobsActionResultMsg{notice: strings.TrimSpace(fmt.Sprintf("Recovery %s: %s. %s", shortID(res.ID), SafeLine(res.Status), warning)), repoll: true}
			}
		},
	}
}

func (v *JobsView) clampSelection() {
	v.sel[0] = clampIdx(v.sel[0], len(v.snap.Jobs))
	v.sel[1] = clampIdx(v.sel[1], len(v.snap.Blocked))
	v.sel[2] = clampIdx(v.sel[2], len(v.snap.Recovery))
}

func breakerMeterSpans(th Theme, b *scheduler.BreakerState) []cellSpan {
	runsRatio := float64(b.LLMRuns) / float64(max(1, b.Limits.RunsPerHour))
	tokRatio := float64(b.Tokens) / float64(max(1, b.Limits.TokensPerHour))
	ratio := max(runsRatio, tokRatio)
	const total = 10
	cells := int(math.Round(ratio * total))
	if b.OpenUntil != nil {
		cells = total
	}
	cells = min(max(0, cells), total)
	barSt := th.OK
	if b.OpenUntil != nil {
		barSt = th.ErrBold
	} else if ratio >= 0.75 {
		barSt = th.WarnBold
	}
	var out []cellSpan
	if th.Plain {
		out = append(out, span("["+strings.Repeat("#", cells)+strings.Repeat("-", total-cells)+"] ", th.Body))
	} else {
		if cells > 0 {
			out = append(out, span(strings.Repeat("━", cells), barSt))
		}
		if total-cells > 0 {
			out = append(out, span(strings.Repeat("─", total-cells), th.Border))
		}
		out = append(out, spanPlain("  "))
	}
	out = append(out,
		span(fmt.Sprintf("%d/%d runs", b.LLMRuns, b.Limits.RunsPerHour), th.Body),
		span(" · ", th.Subtle),
		span(fmt.Sprintf("%s/%s tokens", fmtK(b.Tokens), fmtK(b.Limits.TokensPerHour)), th.Muted),
	)
	if b.OpenUntil != nil {
		out = append(out, spanPlain("  "), chipSpan(th, "Open until "+b.OpenUntil.UTC().Format("15:04 UTC"), chipDanger))
	}
	return out
}

func jobChipSpan(th Theme, j scheduler.Job) cellSpan {
	if !j.Enabled {
		return chipSpan(th, "Paused", chipMuted)
	}
	st := displayJobState(j)
	switch st {
	case string(scheduler.WaitingApproval):
		return chipSpan(th, "Waiting", chipWarn)
	case "needs_repin":
		return chipSpan(th, "Needs repin", chipWarn)
	case string(scheduler.Failed):
		return chipSpan(th, "Failed", chipDanger)
	case string(scheduler.Running):
		return chipSpan(th, "Running", chipOK)
	}
	return chipSpan(th, capFirst(fallback(SafeLine(st), "idle")), chipMuted)
}

func recoveryChipSpan(th Theme, status string) cellSpan {
	switch status {
	case recovery.Committed, recovery.Recovered:
		return chipSpan(th, capFirst(status), chipOK)
	case recovery.Unknown:
		return chipSpan(th, "Outcome unknown", chipWarn)
	case "failed", recovery.RecoveryFailed, recovery.PreparationFailed, recovery.ValidationFailed:
		return chipSpan(th, capFirst(strings.ReplaceAll(SafeLine(status), "_", " ")), chipDanger)
	}
	return chipSpan(th, capFirst(strings.ReplaceAll(SafeLine(status), "_", " ")), chipMuted)
}

func fpDisplay(fp recovery.Fingerprint) string {
	if !fp.Exists {
		return "absent"
	}
	return fmt.Sprintf("%s (%d B)", fallback(shortID(fp.SHA256), "no digest"), fp.Bytes)
}

func (v *JobsView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	th := v.theme
	now := v.nowFn()
	unavailable := v.schedulerErr != ""

	bannerRows := func(icon, text string, danger bool) [][]cellSpan {
		bg := th.WarnSubtle
		iconSt, textSt := th.BannerWarnIcon, th.BannerWarn
		mark := icon + " "
		if danger {
			bg = th.ErrSubtle
			iconSt, textSt = th.BannerDangerIcon, th.BannerDanger
		}
		if th.Plain {
			if danger {
				mark = "error: "
			} else {
				mark = "warning: "
			}
		}
		ind := " " + strings.Repeat(" ", ansi.StringWidth(mark))
		wrapped := wrapPlain(text, max(12, width-ansi.StringWidth(ind)-1))
		out := make([][]cellSpan, len(wrapped))
		for i, l := range wrapped {
			var row []cellSpan
			if i == 0 {
				row = []cellSpan{spanPlain(" "), spanBg(mark, iconSt), spanBg(l, textSt)}
			} else {
				row = []cellSpan{spanPlain(ind), spanBg(l, textSt)}
			}
			out[i] = fillRowSpans(th, row, width, bg)
		}
		return out
	}

	var rows [][]cellSpan
	switch {
	case unavailable:
		rows = append(rows, bannerRows("✗", "Scheduler unavailable: "+v.schedulerErr, true)...)
	case v.loaded && !v.snap.DaemonRunning:
		rows = append(rows, bannerRows("▲", "Scheduler daemon is not running. Start with: cvkeharness daemon run", false)...)
	case v.loaded:
		mark := "● "
		if th.Plain {
			mark = "ok: "
		}
		leaseWord := "leases"
		if v.snap.ActiveLeases == 1 {
			leaseWord = "lease"
		}
		rows = append(rows, clipSpans([]cellSpan{
			spanPlain("  "),
			span(mark, th.OK),
			span(fmt.Sprintf("Scheduler daemon running · %d active %s · %d queued", v.snap.ActiveLeases, leaseWord, v.snap.QueueDepth), th.Muted),
		}, width))
	case v.backend == nil:
		rows = append(rows, clipSpans([]cellSpan{spanPlain("  "), span("State store unavailable. Jobs, runs and recovery need it.", th.Muted)}, width))
	default:
		rows = append(rows, []cellSpan{spanPlain("  "), span("Loading scheduler state…", th.Muted)})
	}
	if v.loadErr != "" {
		p := "✗ "
		if th.Plain {
			p = "error: "
		}
		rows = append(rows, wrapSpanRows("  ", th.Err, p+"Load error: "+v.loadErr, width-2)...)
	}
	if v.notice != "" {
		isErr := strings.HasPrefix(v.notice, "Error:")
		mark, markSt, bodySt := "✓ ", th.OK, th.Body
		if isErr {
			mark, markSt, bodySt = "✗ ", th.Err, th.Err
		}
		if th.Plain {
			if isErr {
				mark = "error: "
			} else {
				mark = "ok: "
			}
		}
		txt := strings.TrimSpace(strings.TrimPrefix(v.notice, "Error:"))
		rows = append(rows, clipSpans([]cellSpan{spanPlain("  "), span(mark, markSt), span(txt, bodySt)}, width))
	}
	rows = append(rows, nil)

	// Sub-tabs with integrated heavy underline rail.
	secs := []struct {
		label string
		count int
	}{
		{"Scheduled", len(v.snap.Jobs)},
		{"Blocked", len(v.snap.Blocked)},
		{"Recovery", len(v.snap.Recovery)},
	}
	tabRow := []cellSpan{spanPlain("  ")}
	subStart, subLen := 2, 0
	for i, sec := range secs {
		active := int(v.section) == i
		if i > 0 {
			tabRow = append(tabRow, spanPlain("   "))
		}
		stCol := spansWidth(tabRow)
		if th.Plain {
			txt := fmt.Sprintf("%s (%d)", sec.label, sec.count)
			if active {
				tabRow = append(tabRow, span("["+txt+"]", th.Body))
				subStart, subLen = stCol, ansi.StringWidth(txt)+2
			} else {
				tabRow = append(tabRow, span(txt, th.Body))
			}
		} else {
			lblSt, cntSt := th.Muted, th.Subtle
			if active {
				lblSt, cntSt = th.Bold, th.Accent
			}
			tabRow = append(tabRow, span(sec.label, lblSt), span(fmt.Sprintf(" %d", sec.count), cntSt))
			if active {
				subStart, subLen = stCol, spansWidth(tabRow)-stCol
			}
		}
	}
	rows = append(rows, clipSpans(tabRow, width))
	rows = append(rows, railRuleSpans(th, width, subStart, subLen, 2))

	bodyH := max(0, height-len(rows))
	var body [][]cellSpan

	if unavailable {
		body = append(body, wrapSpanRows("  ", th.Muted, "Jobs can't load until the scheduler is available.", width-2)...)
	} else {
		switch v.section {
		case sectionJobs:
			body = v.renderScheduledSection(width, bodyH, now)
		case sectionBlocked:
			body = v.renderBlockedSection(width, bodyH, now)
		case sectionRecovery:
			body = v.renderRecoverySection(width, bodyH, now)
		}
	}

	all := append(rows, fitSpanHeight(body, bodyH)...)
	all = fitSpanHeight(all, height)
	lines := make([]string, len(all))
	for i, r := range all {
		lines[i] = clampFrame(renderSpans(th, clampSpans(r, width)), width)
	}
	return strings.Join(lines, "\n")
}

func (v *JobsView) renderScheduledSection(cols, bodyH int, now time.Time) [][]cellSpan {
	th := v.theme
	if len(v.snap.Jobs) == 0 {
		return wrapSpanRows("  ", th.Muted, `No scheduled jobs. Add one with: cvkeharness jobs add --name ... --schedule "every 15m" --prompt ...`, cols-2)
	}
	selIdx := clampIdx(v.sel[0], len(v.snap.Jobs))
	v.sel[0] = selIdx

	maxNameW := 8
	maxSchedW := 8
	for _, j := range v.snap.Jobs {
		if w := ansi.StringWidth(fallback(SafeLine(j.Name), shortID(j.ID))); w > maxNameW {
			maxNameW = w
		}
		if w := ansi.StringWidth(formatSchedulePlain(j.Schedule)); w > maxSchedW {
			maxSchedW = w
		}
	}
	nameW := min(24, maxNameW) + 2
	showSched := cols >= 80
	schedW := min(18, maxSchedW) + 2
	maxList := max(2, min(len(v.snap.Jobs), max(1, bodyH/3)))
	start := windowStart(selIdx, maxList, len(v.snap.Jobs))

	var body [][]cellSpan
	for i := start; i < min(len(v.snap.Jobs), start+maxList); i++ {
		job := v.snap.Jobs[i]
		isSel := i == selIdx
		ch := jobChipSpan(th, job.Job)
		name := fallback(SafeLine(job.Name), shortID(job.ID))
		left := []cellSpan{
			spanPlain("  "),
			ptrSpan(th, isSel),
			span(padTo(clipDisplay(name, nameW-2), nameW), th.Body),
			ch,
			spanPlain(strings.Repeat(" ", max(1, 14-ansi.StringWidth(ch.text)))),
		}
		if showSched {
			sched := formatSchedulePlain(job.Schedule)
			left = append(left, span(padTo(clipDisplay(sched, schedW-2), schedW), th.Muted))
		}
		nextTxt := "paused"
		if job.Enabled {
			nextTxt = "next " + formatNextRun(job.NextRunAt, now)
		}
		row := lrSpans(left, []cellSpan{span(nextTxt, th.Muted), spanPlain("  ")}, cols)
		if isSel && !th.Plain {
			row = selRowSpans(th, row, cols)
		}
		body = append(body, row)
	}
	if len(v.snap.Jobs) > maxList {
		body = append(body, []cellSpan{spanPlain("    "), span(fmt.Sprintf("%d-%d of %d", start+1, min(len(v.snap.Jobs), start+maxList), len(v.snap.Jobs)), th.Subtle)})
	}

	cur := v.snap.Jobs[selIdx]
	if th.Plain {
		body = append(body, ruleSpans(th, cols, 2))
	} else {
		body = append(body, nil)
	}

	var det [][]cellSpan
	curName := fallback(SafeLine(cur.Name), shortID(cur.ID))
	det = append(det, lrSpans(
		[]cellSpan{spanPlain("  "), span(curName, th.Bold)},
		[]cellSpan{span(formatSchedulePlain(cur.Schedule)+" · last "+formatLastRun(cur.LastRun), th.Muted), spanPlain("  ")},
		cols-2,
	))
	maxLines := 1
	if bodyH >= 20 {
		maxLines = 2
	}
	w := cols - 4
	addDet := func(label, val string, st lipgloss.Style) {
		if val == "" {
			return
		}
		det = append(det, kvSpans(th, "    ", label, 14, val, st, w, kvOpts{maxLines: maxLines})...)
	}
	addDet("Prompt", cardLine(cur.Prompt, 140), th.Body)
	if cur.PinnedPolicyHash != nil && strings.TrimSpace(*cur.PinnedPolicyHash) != "" {
		current := v.snap.CurrentPolicyHash == "" || *cur.PinnedPolicyHash == v.snap.CurrentPolicyHash
		suffix, st := " · current", th.Body
		if !current {
			suffix, st = " · outdated, needs repin", th.Warn
		}
		addDet("Policy pin", shortID(*cur.PinnedPolicyHash)+suffix, st)
	}
	if cur.ToolAllowlist != nil {
		parts := strings.Split(SafeLine(strings.TrimSpace(*cur.ToolAllowlist)), ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		addDet("Tools", strings.Join(parts, ", "), th.Body)
	}
	switch {
	case cur.Probe != nil:
		addDet("Probe", formatProbe(*cur.Probe), th.Body)
	case cur.ProbeSpec != nil:
		prefix := "▲ "
		if th.Plain {
			prefix = "warning: "
		}
		addDet("Probe", prefix+"Unreadable probe pin. Repin the job.", th.Warn)
	}
	if p := cur.LastProbe; p != nil {
		last := SafeLine(p.Health.Summary())
		if p.ExitCode != nil {
			last += fmt.Sprintf(" (exit %d)", *p.ExitCode)
		}
		addDet("Last probe", last+" · "+formatRelativeAge(p.At, now), th.Muted)
	}
	if cur.Breaker != nil {
		det = append(det, kvSpans(th, "    ", "Breaker", 14, "", th.Body, w, kvOpts{valueSpans: breakerMeterSpans(th, cur.Breaker)})...)
	}
	if cur.LastRun != nil {
		addDet("Last summary", cardLine(cur.LastRun.Summary, 140), th.Body)
	}
	body = append(body, panelizeSpans(th, det, cols)...)
	return body
}

func (v *JobsView) renderBlockedSection(cols, bodyH int, now time.Time) [][]cellSpan {
	th := v.theme
	if len(v.snap.Blocked) == 0 {
		return wrapSpanRows("  ", th.Muted, "No blocked approvals. When an unattended job needs confirmation, it shows up here.", cols-2)
	}
	selIdx := clampIdx(v.sel[1], len(v.snap.Blocked))
	v.sel[1] = selIdx
	maxItems := max(1, (bodyH+1)/3)
	start := windowStart(selIdx, maxItems, len(v.snap.Blocked))
	end := min(len(v.snap.Blocked), start+maxItems)

	var body [][]cellSpan
	for i := start; i < end; i++ {
		b := v.snap.Blocked[i]
		card := b.Approval.Request.Card
		meta := inspectCard(card)
		var right cellSpan
		hasRight := false
		if b.PolicyChanged {
			right, hasRight = span("Policy changed", th.WarnBold), true
		} else {
			right, hasRight = approvalRightSpan(th, "", b.Approval.Request.ExpiresAt, now)
		}
		metaParts := append([]string{"asked " + formatRelativeAge(b.CreatedAt, now)}, approvalTargetMeta(card)...)
		jobTitle := fallback(SafeLine(b.JobName), shortID(b.Approval.JobID))
		title := joinNonEmpty(" · ", jobTitle, fallback(cardLine(card.Summary, 48), cardLine(card.Action, 32)))
		if i > start {
			body = append(body, nil)
		}
		body = append(body, twoLineApprovalSpans(th, i == selIdx, meta.tier, title, right, hasRight, strings.Join(metaParts, " · "), cols)...)
	}
	if len(v.snap.Blocked) > maxItems && len(body) < bodyH {
		body = append(body, []cellSpan{spanPlain("    "), span(fmt.Sprintf("%d-%d of %d", start+1, end, len(v.snap.Blocked)), th.Subtle)})
	}
	return body
}

func (v *JobsView) renderRecoverySection(cols, bodyH int, now time.Time) [][]cellSpan {
	th := v.theme
	if v.loaded && !v.snap.RecoveryConfigured {
		return wrapSpanRows("  ", th.Muted, fallback(SafeLine(v.snap.RecoveryNote), "Recovery is off. Add a recovery: section with authorized roots to config.yaml to turn it on."), cols-2)
	}
	if len(v.snap.Recovery) == 0 {
		return [][]cellSpan{{spanPlain("  "), span("No recovery operations recorded yet.", th.Muted)}}
	}
	selIdx := clampIdx(v.sel[2], len(v.snap.Recovery))
	v.sel[2] = selIdx
	maxList := max(2, min(len(v.snap.Recovery), max(1, bodyH/3)))
	start := windowStart(selIdx, maxList, len(v.snap.Recovery))

	var body [][]cellSpan
	for i := start; i < min(len(v.snap.Recovery), start+maxList); i++ {
		r := v.snap.Recovery[i]
		isSel := i == selIdx
		ch := recoveryChipSpan(th, r.Record.Status)
		pathsTxt := fmt.Sprintf("%d paths", r.PathCount)
		if r.PathCount == 1 {
			pathsTxt = "1 path"
		}
		left := []cellSpan{
			spanPlain("  "),
			ptrSpan(th, isSel),
			span(padTo(shortID(r.Record.ID), 14), th.Body),
			ch,
			spanPlain(strings.Repeat(" ", max(1, 18-ansi.StringWidth(ch.text)))),
			span(pathsTxt, th.Muted),
		}
		row := lrSpans(left, []cellSpan{span(formatRelativeAge(r.Record.UpdatedAt, now), th.Muted), spanPlain("  ")}, cols)
		if isSel && !th.Plain {
			row = selRowSpans(th, row, cols)
		}
		body = append(body, row)
	}
	if len(v.snap.Recovery) > maxList {
		body = append(body, []cellSpan{spanPlain("    "), span(fmt.Sprintf("%d-%d of %d", start+1, min(len(v.snap.Recovery), start+maxList), len(v.snap.Recovery)), th.Subtle)})
	}

	op := v.snap.Recovery[selIdx]
	if th.Plain {
		body = append(body, ruleSpans(th, cols, 2))
	} else {
		body = append(body, nil)
	}

	var det [][]cellSpan
	det = append(det, lrSpans(
		[]cellSpan{spanPlain("  "), span("Manifest "+shortID(op.Record.ID), th.Bold)},
		[]cellSpan{span("i Inspect all · R Restore", th.Muted), spanPlain("  ")},
		cols-2,
	))
	w := cols - 4
	det = append(det, kvSpans(th, "    ", "Digest", 14, shortID(op.Record.Digest), th.Body, w, kvOpts{maxLines: 1})...)
	if !op.Record.UpdatedAt.IsZero() {
		det = append(det, kvSpans(th, "    ", "Updated", 14, op.Record.UpdatedAt.UTC().Format(time.RFC3339), th.Muted, w, kvOpts{maxLines: 1})...)
	}
	if prob := SafeLine(strings.TrimSpace(op.Record.Problem)); prob != "" {
		det = append(det, kvSpans(th, "    ", "Problem", 14, prob, th.Err, w, kvOpts{maxLines: 2})...)
	}
	var manifest recovery.Manifest
	if len(op.Record.Manifest) > 0 {
		_ = json.Unmarshal(op.Record.Manifest, &manifest)
	}
	for _, en := range manifest.Entries {
		det = append(det,
			clipSpans([]cellSpan{spanPlain("    "), span(padTo(fallback(SafeLine(en.Action), "change"), 14), th.Muted), span(cardLine(en.Path, maxCardLine), th.Body)}, cols),
			clipSpans([]cellSpan{spanPlain(strings.Repeat(" ", 18)), span(fpDisplay(en.Before)+" → "+fpDisplay(en.After), th.Muted)}, cols),
		)
	}
	body = append(body, panelizeSpans(th, det, cols)...)
	return body
}

// RecoveryInspectView renders a full-body inline manifest inspector for a recovery operation.
type RecoveryInspectView struct {
	op        recovery.Operation
	theme     Theme
	scroll    int
	maxScroll int
	bodyH     int
	onRecover func() tea.Cmd
}

func (m *RecoveryInspectView) Title() string { return "Recovery operation " + shortID(m.op.ID) }

func (m *RecoveryInspectView) Hints() []KeyHint {
	return []KeyHint{{"↑↓", "Scroll"}, {"R", "Restore"}, {"Esc", "Back"}}
}

func (m *RecoveryInspectView) Update(msg tea.Msg) (InlineView, bool, tea.Cmd) {
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, false, nil
	}
	half := max(1, m.bodyH/2)
	if half == 0 {
		half = 5
	}
	switch k.String() {
	case "up", "k":
		m.scroll = max(0, m.scroll-1)
	case "down", "j":
		m.scroll = min(m.maxScroll, m.scroll+1)
	case "ctrl+u", "pgup":
		m.scroll = max(0, m.scroll-half)
	case "ctrl+d", "pgdown", " ":
		m.scroll = min(m.maxScroll, m.scroll+half)
	case "g", "home":
		m.scroll = 0
	case "G", "end":
		m.scroll = m.maxScroll
	case "R":
		var cmd tea.Cmd
		if m.onRecover != nil {
			cmd = m.onRecover()
		}
		return m, true, cmd
	case "esc", "enter", "q", "i":
		return m, true, nil
	}
	return m, false, nil
}

func (m *RecoveryInspectView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	th := m.theme
	sep := "›"
	if th.Plain {
		sep = ">"
	}
	head := [][]cellSpan{
		{spanPlain("  "), span("Jobs "+sep+" Recovery", th.Muted)},
		lrSpans([]cellSpan{spanPlain("  "), span("Recovery operation "+shortID(m.op.ID), th.Bold)}, []cellSpan{span("Esc to go back", th.Muted), spanPlain("  ")}, width),
		nil,
	}
	w := max(12, width-2)
	var body [][]cellSpan
	statusLabelW := 13
	if th.Plain {
		statusLabelW = 14
	}
	body = append(body, kvSpans(th, "  ", "Status", statusLabelW, "", th.Body, w, kvOpts{valueSpans: []cellSpan{recoveryChipSpan(th, m.op.Status)}})...)
	body = append(body, kvSpans(th, "  ", "Digest", 14, SafeLine(m.op.Digest), th.Body, w, kvOpts{})...)
	if !m.op.UpdatedAt.IsZero() {
		body = append(body, kvSpans(th, "  ", "Updated", 14, m.op.UpdatedAt.UTC().Format(time.RFC3339), th.Body, w, kvOpts{})...)
	}
	if prob := SafeLine(strings.TrimSpace(m.op.Problem)); prob != "" {
		body = append(body, kvSpans(th, "  ", "Problem", 14, prob, th.Err, w, kvOpts{})...)
	}
	body = append(body, nil)
	body = append(body, []cellSpan{
		spanPlain("  "),
		span(fmt.Sprintf("Manifest entries (%d)", len(m.op.Plan.Entries)), th.MutedBold),
		span(" · digests and sizes only", th.Muted),
	})
	for _, en := range m.op.Plan.Entries {
		body = append(body, clipSpans([]cellSpan{
			spanPlain("    "),
			span(padTo(fallback(SafeLine(en.Action), "change"), 10), th.Muted),
			span(cardLine(en.Path, maxCardLine), th.Body),
		}, width))
		body = append(body, kvSpans(th, strings.Repeat(" ", 14), "Before", 8, fpDisplay(en.Before), th.Muted, w, kvOpts{})...)
		body = append(body, kvSpans(th, strings.Repeat(" ", 14), "After", 8, fpDisplay(en.After), th.Muted, w, kvOpts{})...)
	}
	if len(m.op.Plan.Entries) == 0 {
		body = append(body, []cellSpan{spanPlain("    "), span("No file entries.", th.Muted)})
	}

	bodyH := max(1, height-len(head))
	m.maxScroll = max(0, len(body)-bodyH)
	m.bodyH = bodyH
	m.scroll = min(max(0, m.scroll), m.maxScroll)

	vis := body[m.scroll:min(len(body), m.scroll+bodyH)]
	all := append(head, vis...)
	all = fitSpanHeight(all, height)
	lines := make([]string, len(all))
	for i, r := range all {
		lines[i] = clampFrame(renderSpans(th, clampSpans(r, width)), width)
	}
	return strings.Join(lines, "\n")
}

type StoreJobsOptions struct {
	DB                 *state.Store
	Scheduler          *scheduler.Store
	Recovery           *recovery.Engine
	RecoveryConfigured bool
	RecoveryNote       string
	LoadPolicyAuth     func(context.Context) (authority.Authority, sp.EffectivePolicy, error)
	BreakerLimits      scheduler.BreakerLimits
}

type StoreJobsBackend struct {
	db             *state.Store
	sched          *scheduler.Store
	rec            *recovery.Engine
	recConfigured  bool
	recNote        string
	loadPolicyAuth func(context.Context) (authority.Authority, sp.EffectivePolicy, error)
	limits         scheduler.BreakerLimits
}

func NewStoreJobsBackend(o StoreJobsOptions) *StoreJobsBackend {
	return &StoreJobsBackend{o.DB, o.Scheduler, o.Recovery, o.RecoveryConfigured, o.RecoveryNote, o.LoadPolicyAuth, o.BreakerLimits}
}

func (b *StoreJobsBackend) Poll(ctx context.Context) (JobsSnapshot, error) {
	snap := JobsSnapshot{RecoveryConfigured: b.recConfigured, RecoveryNote: b.recNote}
	var auth authority.Authority
	if b.loadPolicyAuth != nil {
		if a, pol, err := b.loadPolicyAuth(ctx); err == nil {
			auth, snap.CurrentPolicyHash = a, pol.Hash
		}
	}
	if b.sched != nil {
		st, err := b.sched.Status(ctx)
		if err != nil {
			return snap, err
		}
		snap.ActiveLeases, snap.DaemonRunning, snap.QueueDepth = len(st.Owners), st.DaemonRunning(), st.QueueDepth
		names := map[string]string{}
		for _, j := range st.Jobs {
			names[j.ID] = j.Name
			if auth != nil {
				if pins, err := j.CheckPins(ctx, auth); err == nil {
					j.PinStatus = pins
				}
			}
			if j.Probe != nil {
				if br, err := b.sched.ProbeBreaker(ctx, j, b.limits); err == nil {
					j.Breaker = &br
				}
			}
			snap.Jobs = append(snap.Jobs, JobItem{Job: j})
		}
		pending, err := b.sched.Pending(ctx)
		if err != nil {
			return snap, err
		}
		for _, a := range pending {
			item := BlockedItem{Approval: a, JobName: names[a.JobID]}
			if !a.Request.ExpiresAt.IsZero() {
				item.CreatedAt = a.Request.ExpiresAt.Add(-15 * time.Minute)
			}
			if snap.CurrentPolicyHash != "" && a.PolicyHash() != snap.CurrentPolicyHash {
				item.PolicyChanged, item.PolicyReason = true, "security policy changed since this card was reviewed"
			}
			snap.Blocked = append(snap.Blocked, item)
		}
	}
	if b.rec != nil {
		if ops, err := b.rec.List(ctx); err == nil {
			for _, op := range ops {
				var m struct {
					Entries []json.RawMessage `json:"entries"`
				}
				_ = json.Unmarshal(op.Manifest, &m)
				snap.Recovery = append(snap.Recovery, RecoveryItem{Record: op, PathCount: len(m.Entries)})
			}
		} else {
			snap.RecoveryNote = "recovery list error: " + SafeLine(err.Error())
		}
	}
	return snap, nil
}

func (b *StoreJobsBackend) SetEnabled(ctx context.Context, id string, on bool) error {
	if b.sched == nil {
		return errors.New("scheduler store unavailable")
	}
	auth, _, err := b.authority(ctx)
	if err != nil {
		return err
	}
	return b.sched.SetEnabled(ctx, id, on, auth)
}

func (b *StoreJobsBackend) RunNow(ctx context.Context, id string) (string, error) {
	if b.sched == nil {
		return "", errors.New("scheduler store unavailable")
	}
	auth, _, err := b.authority(ctx)
	if err != nil {
		return "", err
	}
	return b.sched.RunNowPinned(ctx, id, auth)
}

func (b *StoreJobsBackend) DecideApproval(ctx context.Context, id string, dec approval.Decision) error {
	if b.sched == nil {
		return errors.New("scheduler store unavailable")
	}
	auth, _, err := b.authority(ctx)
	if err != nil {
		return err
	}
	review, err := b.sched.Review(ctx, id, auth)
	if err != nil {
		return err
	}
	if dec.Outcome == approval.Approved {
		if auth, _, err = b.authority(ctx); err != nil {
			return err
		}
	}
	return b.sched.Decide(ctx, review, dec, auth)
}

func (b *StoreJobsBackend) InspectRecovery(ctx context.Context, id string) (recovery.Operation, error) {
	if b.rec == nil {
		return recovery.Operation{}, errors.New("recovery engine is not configured")
	}
	return b.rec.Inspect(ctx, id)
}

func (b *StoreJobsBackend) RecoverOperation(ctx context.Context, op recovery.Operation, dec approval.Decision) (recovery.Operation, string, error) {
	if b.rec == nil {
		return recovery.Operation{}, "", errors.New("recovery engine is not configured")
	}
	kind := recoveryToolAction("recover", op)
	auth, _, loadErr := b.authority(ctx)
	auditErr := loadErr
	if loadErr == nil {
		if err := auth.Audit(context.WithoutCancel(ctx), authority.AuditEvent{Time: time.Now(), Kind: authority.AuditApprovalDecided, ActionKind: tools.RecoveryManageName, Target: op.Digest, Decision: string(approval.Approved), Reason: "operator recovery TUI", Tier: dec.Tier.String(), Channel: "tui"}); err != nil {
			auditErr = fmt.Errorf("approval: %w", err)
		}
	}
	fn := map[string]func(context.Context, string, string) (recovery.Operation, error){
		"recover_ssh": b.rec.RecoverSSH, "recover_snapshot": b.rec.RecoverSnapshot, "recover_service": b.rec.RecoverService,
	}[kind]
	if fn == nil {
		fn = b.rec.Recover
	}
	res, err := fn(ctx, op.ID, op.Digest)
	if loadErr == nil {
		reason := kind + " (operator recovery TUI)"
		if err != nil {
			reason += ": " + err.Error()
		}
		if err := auth.Audit(context.WithoutCancel(ctx), authority.AuditEvent{Time: time.Now(), Kind: authority.AuditRecoveryOutcome, ActionKind: tools.RecoveryManageName, Target: res.ID, Decision: res.Status, Reason: reason}); err != nil {
			auditErr = errors.Join(auditErr, fmt.Errorf("outcome: %w", err))
		}
	}
	var warning string
	if auditErr != nil {
		warning = "Warning: audit event not recorded: " + SafeLine(auditErr.Error())
	}
	return res, warning, err
}

func (b *StoreJobsBackend) authority(ctx context.Context) (authority.Authority, sp.EffectivePolicy, error) {
	if b.loadPolicyAuth != nil {
		return b.loadPolicyAuth(ctx)
	}
	cfg, err := config.Load()
	if err != nil {
		return nil, sp.EffectivePolicy{}, err
	}
	pol, err := cfg.EffectiveSecurity()
	if err != nil {
		return nil, sp.EffectivePolicy{}, err
	}
	auth, err := authority.New(ctx, b.db, authority.Options{Policy: pol})
	return auth, pol, err
}

func recoveryToolAction(base string, op recovery.Operation) string {
	switch {
	case op.Plan.SSH != nil:
		return base + "_ssh"
	case op.Plan.Snapshot != nil:
		return base + "_snapshot"
	case op.Plan.Service != nil:
		return base + "_service"
	}
	return base
}

func displayJobState(j scheduler.Job) string {
	switch j.State {
	case string(scheduler.WaitingApproval), string(scheduler.Running), string(scheduler.Queued):
		return j.State
	}
	if j.PinStatus != "" && j.PinStatus != scheduler.PinsCurrent {
		return "needs_repin"
	}
	return j.State
}

func formatProbe(p scheduler.ProbeSpec) string {
	args := make([]string, len(p.Argv))
	for i, a := range p.Argv {
		a = SafeLine(a)
		if a == "" || strings.ContainsAny(a, " \t'\"\\") {
			a = strconv.Quote(a)
		}
		args[i] = a
	}
	out := strings.Join(args, " ") + fmt.Sprintf(" · expect exit %d", p.ExitCode)
	if p.StdoutPattern != "" {
		out += " · stdout ~ /" + SafeLine(p.StdoutPattern) + "/"
	}
	return out + " · timeout " + p.Timeout.String()
}

func selPtr(sel bool) string { return map[bool]string{true: "▸ ", false: "  "}[sel] }
func formatJobStatus(st string) string {
	if r, ok := map[string]string{string(scheduler.WaitingApproval): "waiting for approval", "needs_repin": "needs repin", "": "scheduled"}[strings.TrimSpace(st)]; ok {
		return r
	}
	return SafeLine(st)
}
func formatSchedulePlain(spec string) string {
	spec = strings.TrimSpace(SafeLine(spec))
	if r, ok := strings.CutPrefix(spec, "every "); ok {
		return "Every " + strings.TrimSpace(r)
	}
	if r, ok := strings.CutPrefix(spec, "at "); ok {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(r)); err == nil {
			return "Once at " + t.UTC().Format("2006-01-02 15:04 UTC")
		}
		return "Once at " + strings.TrimSpace(r)
	}
	return fallback(spec, "unscheduled")
}
func formatNextRun(next *time.Time, now time.Time) string {
	if next == nil || next.IsZero() {
		return "none"
	}
	if d, abs := next.Sub(now).Round(time.Second), next.UTC().Format("15:04 UTC"); d <= 0 {
		return fmt.Sprintf("due (%s)", abs)
	} else {
		return fmt.Sprintf("in %s (%s)", formatCompactDur(d), abs)
	}
}
func formatLastRun(r *scheduler.Run) string {
	if r == nil {
		return "never"
	}
	if r.ErrorCode != "" {
		return formatJobStatus(string(r.Status)) + " (" + SafeLine(string(r.ErrorCode)) + ")"
	}
	return formatJobStatus(string(r.Status))
}
func formatRelativeAge(t, now time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	if d := now.Sub(t).Round(time.Second); d < 0 {
		return "just now"
	} else {
		return formatCompactDur(d) + " ago"
	}
}
func formatExpiry(exp, now time.Time) string {
	if exp.IsZero() {
		return "no expiry"
	}
	if d := exp.Sub(now).Round(time.Second); d <= 0 {
		return "expired"
	} else {
		return "expires in " + formatCompactDur(d)
	}
}
func formatCompactDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", max(1, int(d.Seconds())))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d/time.Hour), int((d%time.Hour)/time.Minute))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}
func shortID(id string) string {
	if id = SafeLine(strings.TrimSpace(id)); len(id) > 12 {
		return id[:12]
	}
	return id
}
func clampIdx(i, n int) int {
	if n <= 0 {
		return 0
	}
	return min(max(0, i), n-1)
}
func windowStart(sel, maxVis, total int) int {
	if total <= maxVis || sel < maxVis {
		return 0
	}
	return min(sel-maxVis+1, total-maxVis)
}
