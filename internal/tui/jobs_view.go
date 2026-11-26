package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/recovery"
	"github.com/glebenator/cvkeharness/scheduler"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

// DefaultJobsPollInterval is the background polling cadence for JobsView.
const DefaultJobsPollInterval = 5 * time.Second

// JobItem extends scheduler.Job with optional fields omitted when empty.
type JobItem struct {
	scheduler.Job
	LastProbeHealth, BreakerState string
}

// BlockedItem pairs a pending scheduler approval with display metadata.
type BlockedItem struct {
	Approval              scheduler.Approval
	JobName, PolicyReason string
	CreatedAt             time.Time
	PolicyChanged         bool
}

// RecoveryItem summarizes one recovery journal entry.
type RecoveryItem struct {
	Record    recovery.OperationRecord
	PathCount int
}

// JobsSnapshot is the read-only state rendered by JobsView.
type JobsSnapshot struct {
	DaemonRunning, RecoveryConfigured bool
	ActiveLeases, QueueDepth          int
	CurrentPolicyHash, RecoveryNote   string
	Jobs                              []JobItem
	Blocked                           []BlockedItem
	Recovery                          []RecoveryItem
}

// JobsBackend supplies asynchronous reads and mutations for JobsView.
type JobsBackend interface {
	Poll(ctx context.Context) (JobsSnapshot, error)
	SetEnabled(ctx context.Context, jobID string, enabled bool) error
	RunNow(ctx context.Context, jobID string) (string, error)
	DecideApproval(ctx context.Context, approvalID string, decision approval.Decision) error
	InspectRecovery(ctx context.Context, opID string) (recovery.Operation, error)
	RecoverOperation(ctx context.Context, op recovery.Operation) (recovery.Operation, error)
}

// JobsOptions configures JobsView.
type JobsOptions struct {
	Backend      JobsBackend
	Theme        Theme
	Now          func() time.Time
	Context      context.Context
	PollInterval time.Duration // 0 uses DefaultJobsPollInterval; <0 disables timer.
	Target       approval.Target
}

type jobsSection int

const (
	sectionJobs jobsSection = iota
	sectionBlocked
	sectionRecovery
)

type (
	jobsPollTickMsg   struct{}
	jobsPollResultMsg struct {
		snap JobsSnapshot
		err  error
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

// JobsView implements tab 3 ("Jobs") and acts as an ApprovalSource.
type JobsView struct {
	backend      JobsBackend
	theme        Theme
	nowFn        func() time.Time
	ctx          context.Context
	pollInterval time.Duration
	target       approval.Target
	snap         JobsSnapshot
	loaded       bool
	loadErr      string
	notice       string
	section      jobsSection
	sel          [3]int
}

// NewJobsView creates a JobsView bound to opts.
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
	return &JobsView{backend: opts.Backend, theme: opts.Theme, nowFn: now, ctx: ctx, pollInterval: iv, target: opts.Target}
}

func (v *JobsView) ID() ViewID          { return ViewJobs }
func (v *JobsView) Title() string       { return "Jobs" }
func (v *JobsView) Badge() string       { return "" }
func (v *JobsView) CapturesInput() bool { return false }

// SetBackend swaps the underlying backend (used after first-run onboarding).
func (v *JobsView) SetBackend(b JobsBackend, target approval.Target) {
	v.backend, v.target = b, target
}

func (v *JobsView) Init() tea.Cmd {
	if v.backend == nil {
		return nil
	}
	if v.pollInterval > 0 {
		return tea.Batch(v.pollCmd(), v.tickCmd())
	}
	return v.pollCmd()
}

func (v *JobsView) tickCmd() tea.Cmd {
	if v.pollInterval <= 0 {
		return nil
	}
	return tea.Tick(v.pollInterval, func(time.Time) tea.Msg { return jobsPollTickMsg{} })
}

func (v *JobsView) pollCmd() tea.Cmd {
	if v.backend == nil {
		return nil
	}
	b, ctx := v.backend, v.ctx
	return func() tea.Msg { s, err := b.Poll(ctx); return jobsPollResultMsg{s, err} }
}

// PendingApprovals implements ApprovalSource from the latest polled snapshot.
func (v *JobsView) PendingApprovals() []PendingApproval {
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
		reason = fallback(SafeLine(strings.TrimSpace(b.PolicyReason)), "security policy changed — run job again for a fresh review")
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

func (v *JobsView) Hints() []KeyHint {
	h := []KeyHint{{"←→/s", "section"}, {"↑↓/jk", "select"}}
	switch v.section {
	case sectionJobs:
		h = append(h, KeyHint{"p", "pause/resume"}, KeyHint{"x", "run now"})
	case sectionBlocked:
		h = append(h, KeyHint{"Enter", "review card"})
	case sectionRecovery:
		h = append(h, KeyHint{"i/Enter", "inspect"}, KeyHint{"R", "recover"})
	}
	return append(h, KeyHint{"r", "refresh"}, KeyHint{"?", "help"})
}

func (v *JobsView) Update(msg tea.Msg) (View, tea.Cmd) {
	switch m := msg.(type) {
	case ViewFocusedMsg:
		if m.ID == ViewJobs {
			return v, v.pollCmd()
		}
	case jobsPollTickMsg:
		return v, tea.Batch(v.pollCmd(), v.tickCmd())
	case jobsPollResultMsg:
		if m.err != nil {
			v.loadErr = SafeLine(m.err.Error())
		} else {
			v.snap, v.loaded, v.loadErr = m.snap, true, ""
			v.clampSelection()
		}
	case jobsActionResultMsg:
		if m.err != nil {
			v.notice = "Error: " + SafeLine(m.err.Error())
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
			return v, func() tea.Msg { return OpenModalMsg{Modal: &RecoveryInspectModal{op: m.op, theme: v.theme}} }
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
				lines := []string{"Queue an immediate run for job: " + name, "Schedule: " + formatSchedulePlain(job.Schedule), "Prompt: " + cardLine(job.Prompt, 140)}
				modal := NewConfirmModal("Run job now?", lines, "run now", v.theme, func() tea.Cmd {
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
				res, rerr := b.RecoverOperation(ctx, op)
				if rerr != nil {
					return jobsActionResultMsg{err: rerr, repoll: true}
				}
				return jobsActionResultMsg{notice: fmt.Sprintf("Recovery %s: %s.", shortID(res.ID), SafeLine(res.Status)), repoll: true}
			}
		},
	}
}

func (v *JobsView) clampSelection() {
	v.sel[0] = clampIdx(v.sel[0], len(v.snap.Jobs))
	v.sel[1] = clampIdx(v.sel[1], len(v.snap.Blocked))
	v.sel[2] = clampIdx(v.sel[2], len(v.snap.Recovery))
}

func (v *JobsView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	w, now := max(1, width-2), v.nowFn()
	var rows []string
	switch {
	case v.loaded && !v.snap.DaemonRunning:
		rows = append(rows, " "+v.theme.WarnBold.Render(clipDisplay("The scheduler daemon is not running — start it with `cvkeharness daemon run`", w)))
	case v.loaded:
		rows = append(rows, " "+v.theme.OK.Render(clipDisplay(fmt.Sprintf("Scheduler daemon active · %d lease(s) · %d queued", v.snap.ActiveLeases, v.snap.QueueDepth), w)))
	case v.backend == nil:
		rows = append(rows, " "+v.theme.Muted.Render(clipDisplay("Jobs, Runs & Recovery — state store unavailable", w)))
	default:
		rows = append(rows, " "+v.theme.Muted.Render("Loading scheduler state…"))
	}
	if v.loadErr != "" {
		rows = append(rows, " "+v.theme.Err.Render(clipDisplay("Load error: "+v.loadErr, w)))
	}
	if v.notice != "" {
		st := v.theme.Accent
		if strings.HasPrefix(v.notice, "Error:") {
			st = v.theme.Err
		}
		rows = append(rows, " "+st.Render(clipDisplay(v.notice, w)))
	}

	secHead := func(sec jobsSection, title, hint string) string {
		marker, st := "  ", v.theme.Bold
		if v.section == sec {
			marker, st = "▪ ", v.theme.Accent
		}
		return " " + st.Render(clipDisplay(marker+title+"  ("+hint+")", w))
	}

	// Scheduled jobs + detail pane.
	rows = append(rows, secHead(sectionJobs, fmt.Sprintf("Scheduled jobs (%d)", len(v.snap.Jobs)), "add via cvkeharness jobs add"))
	if len(v.snap.Jobs) == 0 {
		rows = append(rows, "   "+v.theme.Muted.Render(clipDisplay("No scheduled jobs. Create one with `cvkeharness jobs add --name ... --schedule \"every 15m\" --prompt ...`", w-2)))
	} else {
		n := min(len(v.snap.Jobs), max(2, height/4))
		start := windowStart(v.sel[0], n, len(v.snap.Jobs))
		for i := start; i < min(len(v.snap.Jobs), start+n); i++ {
			j, sel := v.snap.Jobs[i], v.section == sectionJobs && i == v.sel[0]
			line := fmt.Sprintf("%s%s [%s] · %s · next %s · last %s", selPtr(sel), fallback(SafeLine(j.Name), shortID(j.ID)), formatJobStatus(j.State), formatSchedulePlain(j.Schedule), formatNextRun(j.NextRunAt, now), formatLastRun(j.LastRun))
			st := v.theme.Body
			if sel {
				st = v.theme.Selected
			} else if j.State == string(scheduler.WaitingApproval) || j.State == "needs_repin" {
				st = v.theme.Warn
			} else if j.State == string(scheduler.Failed) {
				st = v.theme.Err
			}
			rows = append(rows, " "+st.Render(clipDisplay(line, w)))
		}
		rows = append(rows, v.renderJobDetail(v.snap.Jobs[v.sel[0]], w)...)
	}

	// Blocked work.
	rows = append(rows, secHead(sectionBlocked, fmt.Sprintf("Blocked work (%d)", len(v.snap.Blocked)), "Enter opens Effect Card"))
	if len(v.snap.Blocked) == 0 {
		rows = append(rows, "   "+v.theme.Muted.Render(clipDisplay("No blocked approvals. When an unattended job needs confirmation, it appears here.", w-2)))
	} else {
		n := min(len(v.snap.Blocked), max(2, height/5))
		start := windowStart(v.sel[1], n, len(v.snap.Blocked))
		for i := start; i < min(len(v.snap.Blocked), start+n); i++ {
			b, sel := v.snap.Blocked[i], v.section == sectionBlocked && i == v.sel[1]
			meta := inspectCard(b.Approval.Request.Card)
			tierTag, flag := map[bool]string{true: "TIER 2", false: "Tier 1"}[meta.tier == approval.Tier2], ""
			if b.PolicyChanged {
				flag = " [POLICY CHANGED]"
			} else if !b.Approval.Request.ExpiresAt.IsZero() && !now.Before(b.Approval.Request.ExpiresAt) {
				flag = " [EXPIRED]"
			}
			line := fmt.Sprintf("%s[%s] %s — %s · age %s · %s%s", selPtr(sel), tierTag, fallback(SafeLine(b.JobName), shortID(b.Approval.JobID)), fallback(cardLine(b.Approval.Request.Card.Summary, 48), cardLine(b.Approval.Request.Card.Action, 32)), formatRelativeAge(b.CreatedAt, now), formatExpiry(b.Approval.Request.ExpiresAt, now), flag)
			st := v.theme.Body
			if sel {
				st = v.theme.Selected
			} else if flag != "" || meta.tier == approval.Tier2 {
				st = v.theme.ErrBold
			}
			rows = append(rows, " "+st.Render(clipDisplay(line, w)))
		}
	}

	// Recovery operations.
	rows = append(rows, secHead(sectionRecovery, fmt.Sprintf("Recovery (%d)", len(v.snap.Recovery)), "i inspect · R recover"))
	switch {
	case v.loaded && !v.snap.RecoveryConfigured:
		rows = append(rows, "   "+v.theme.Muted.Render(clipDisplay(fallback(SafeLine(v.snap.RecoveryNote), "Recovery is not configured. Add a recovery: section with authorized roots in config.yaml to enable it."), w-2)))
	case len(v.snap.Recovery) == 0:
		rows = append(rows, "   "+v.theme.Muted.Render(clipDisplay("No recovery operations recorded yet.", w-2)))
	default:
		n := min(len(v.snap.Recovery), max(2, height-len(rows)))
		start := windowStart(v.sel[2], n, len(v.snap.Recovery))
		for i := start; i < min(len(v.snap.Recovery), start+n); i++ {
			r, sel := v.snap.Recovery[i], v.section == sectionRecovery && i == v.sel[2]
			line := fmt.Sprintf("%s%s [%s] · %s · %d path(s)", selPtr(sel), shortID(r.Record.ID), SafeLine(r.Record.Status), formatRelativeAge(r.Record.UpdatedAt, now), r.PathCount)
			st := v.theme.Body
			if sel {
				st = v.theme.Selected
			}
			rows = append(rows, " "+st.Render(clipDisplay(line, w)))
		}
	}
	return clampFrame(strings.Join(rows[:min(len(rows), height)], "\n"), width)
}

func (v *JobsView) renderJobDetail(j JobItem, w int) []string {
	var out []string
	add := func(label, val string) {
		if val != "" {
			out = append(out, "   "+v.theme.Muted.Render(label+": ")+v.theme.Body.Render(clipDisplay(val, max(8, w-len(label)-5))))
		}
	}
	add("Prompt", cardLine(j.Prompt, 140))
	if j.PinnedPolicyHash != nil && strings.TrimSpace(*j.PinnedPolicyHash) != "" {
		pin := shortID(*j.PinnedPolicyHash)
		if v.snap.CurrentPolicyHash != "" {
			pin += map[bool]string{true: " (current)", false: " (outdated — needs repin)"}[*j.PinnedPolicyHash == v.snap.CurrentPolicyHash]
		}
		add("Pinned policy", pin)
	}
	if j.ToolAllowlist != nil {
		add("Pinned tools", SafeLine(strings.TrimSpace(*j.ToolAllowlist)))
	}
	probe := ""
	if j.ProbeSpec != nil {
		probe = SafeLine(strings.TrimSpace(*j.ProbeSpec))
	}
	if h := SafeLine(strings.TrimSpace(j.LastProbeHealth)); h != "" {
		if probe != "" {
			probe += " · "
		}
		probe += "health: " + h
	}
	add("Probe", probe)
	add("Breaker", SafeLine(strings.TrimSpace(j.BreakerState)))
	if j.LastRun != nil {
		add("Last summary", cardLine(j.LastRun.Summary, 140))
	}
	return out
}

// RecoveryInspectModal displays a read-only manifest summary (digests & sizes only).
type RecoveryInspectModal struct {
	op     recovery.Operation
	theme  Theme
	scroll int
}

func (m *RecoveryInspectModal) Title() string { return "Recovery Operation " + shortID(m.op.ID) }
func (m *RecoveryInspectModal) Hints() []KeyHint {
	return []KeyHint{{"↑↓/jk", "scroll"}, {"Esc/Enter", "close"}}
}
func (m *RecoveryInspectModal) Update(msg tea.Msg) (Modal, bool, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok {
		switch k.String() {
		case "up", "k":
			m.scroll = max(0, m.scroll-1)
		case "down", "j":
			m.scroll++
		case "esc", "enter", "q", "i", "ctrl+c":
			return m, true, nil
		}
	}
	return m, false, nil
}
func (m *RecoveryInspectModal) View(maxWidth, maxHeight int) string {
	if maxWidth <= 0 || maxHeight <= 0 {
		return ""
	}
	w := min(max(28, maxWidth-6), 84)
	rows := []string{
		m.theme.Accent.Render(clipDisplay(SafeLine(m.Title()), w)),
		m.theme.Body.Render(clipDisplay(fmt.Sprintf("Status: %s · Digest: %s", SafeLine(m.op.Status), shortID(m.op.Digest)), w)),
	}
	if !m.op.UpdatedAt.IsZero() {
		rows = append(rows, m.theme.Muted.Render("Updated: "+m.op.UpdatedAt.UTC().Format(time.RFC3339)))
	}
	if prob := SafeLine(strings.TrimSpace(m.op.Problem)); prob != "" {
		rows = append(rows, m.theme.Err.Render(clipDisplay("Problem: "+prob, w)))
	}
	rows = append(rows, "", m.theme.Bold.Render(fmt.Sprintf("Manifest entries (%d) — digests & sizes only:", len(m.op.Plan.Entries))))
	fpStr := func(fp recovery.Fingerprint) string {
		if !fp.Exists {
			return "absent"
		}
		return fmt.Sprintf("%s (%d B)", fallback(shortID(fp.SHA256), "no-digest"), fp.Bytes)
	}
	for _, en := range m.op.Plan.Entries {
		rows = append(rows,
			m.theme.Body.Render(clipDisplay(fmt.Sprintf("  [%s] %s", fallback(SafeLine(en.Action), "change"), cardLine(en.Path, w-12)), w)),
			m.theme.Muted.Render(clipDisplay(fmt.Sprintf("    before: %s  →  after: %s", fpStr(en.Before), fpStr(en.After)), w)),
		)
	}
	if len(m.op.Plan.Entries) == 0 {
		rows = append(rows, m.theme.Muted.Render("  (no file entries)"))
	}
	vis := max(4, maxHeight-4)
	m.scroll = min(max(0, m.scroll), max(0, len(rows)-vis))
	return clampFrame(m.theme.ModalBorder.Width(min(maxWidth-2, w+4)).Render(strings.Join(rows[m.scroll:min(len(rows), m.scroll+vis)], "\n")), maxWidth)
}

// StoreJobsBackend adapts scheduler.Store and optional recovery.Engine to JobsBackend.
type StoreJobsBackend struct {
	db             *state.Store
	sched          *scheduler.Store
	rec            *recovery.Engine
	recConfigured  bool
	recNote        string
	loadPolicyAuth func(context.Context) (authority.Authority, sp.EffectivePolicy, error)
}

func NewStoreJobsBackend(db *state.Store, sched *scheduler.Store, rec *recovery.Engine, recConfigured bool, recNote string, loadPolicyAuth func(context.Context) (authority.Authority, sp.EffectivePolicy, error)) *StoreJobsBackend {
	return &StoreJobsBackend{db, sched, rec, recConfigured, recNote, loadPolicyAuth}
}

func (b *StoreJobsBackend) Poll(ctx context.Context) (JobsSnapshot, error) {
	snap := JobsSnapshot{RecoveryConfigured: b.recConfigured, RecoveryNote: b.recNote}
	if b.loadPolicyAuth != nil {
		if _, pol, err := b.loadPolicyAuth(ctx); err == nil {
			snap.CurrentPolicyHash = pol.Hash
		}
	}
	if b.sched != nil {
		st, err := b.sched.Status(ctx)
		if err != nil {
			return snap, err
		}
		snap.ActiveLeases, snap.DaemonRunning, snap.QueueDepth = len(st.Owners), len(st.Owners) > 0, st.QueueDepth
		names, pins := map[string]string{}, map[string]string{}
		for _, j := range st.Jobs {
			names[j.ID] = j.Name
			if j.PinnedPolicyHash != nil {
				pins[j.ID] = *j.PinnedPolicyHash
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
			if pin := pins[a.JobID]; pin != "" && snap.CurrentPolicyHash != "" && pin != snap.CurrentPolicyHash {
				item.PolicyChanged, item.PolicyReason = true, "security policy changed since job was pinned"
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
	return b.sched.SetEnabled(ctx, id, on)
}

func (b *StoreJobsBackend) RunNow(ctx context.Context, id string) (string, error) {
	if b.sched == nil {
		return "", errors.New("scheduler store unavailable")
	}
	return b.sched.RunNow(ctx, id)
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

func (b *StoreJobsBackend) RecoverOperation(ctx context.Context, op recovery.Operation) (recovery.Operation, error) {
	if b.rec == nil {
		return recovery.Operation{}, errors.New("recovery engine is not configured")
	}
	kind := recoveryToolAction("recover", op)
	auth, _, aerr := b.authority(ctx)
	if aerr == nil {
		_ = auth.Audit(context.WithoutCancel(ctx), authority.AuditEvent{Time: time.Now(), Kind: authority.AuditApprovalDecided, ActionKind: tools.RecoveryManageName, Target: op.Digest, Decision: string(approval.Approved), Reason: "operator recovery TUI"})
	}
	fn := map[string]func(context.Context, string, string) (recovery.Operation, error){
		"recover_ssh": b.rec.RecoverSSH, "recover_snapshot": b.rec.RecoverSnapshot, "recover_service": b.rec.RecoverService,
	}[kind]
	if fn == nil {
		fn = b.rec.Recover
	}
	res, err := fn(ctx, op.ID, op.Digest)
	if aerr == nil {
		reason := kind + " (operator recovery TUI)"
		if err != nil {
			reason += ": " + err.Error()
		}
		_ = auth.Audit(context.WithoutCancel(ctx), authority.AuditEvent{Time: time.Now(), Kind: authority.AuditRecoveryOutcome, ActionKind: tools.RecoveryManageName, Target: res.ID, Decision: res.Status, Reason: reason})
	}
	return res, err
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
		return "—"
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
		return fmt.Sprintf("%dh%dm", int(d/time.Hour), int((d%time.Hour)/time.Minute))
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
