package tools

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	"github.com/glebenator/cvkeharness/internal/termui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/systemcron"
)

// SystemCronManageName is the exposed name of the user crontab tool.
const SystemCronManageName = "system_cron_manage"

const (
	cronReviewTTL  = authority.MaxGrantTTL + time.Minute
	cronMaxReviews = 64
)

var (
	errCronCommandDenied = errors.New("scheduled command is denied by security policy")
	errCronUnreviewed    = errors.New("crontab mutation was not reviewed or its review expired; review it again")
)

// SystemCronConfig configures system_cron_manage. Authority is required for
// live policy classification and security audit logging.
type SystemCronConfig struct {
	Authority     authority.Authority
	Home, WorkDir string
	Protected     *protected.Set
	Host, Binary  string
	OutputBytes   int
	TrustedPath   []string
	Env           proc.EnvOptions
	GOOS          string
	Timeout       time.Duration
	geteuid       func() int
}

// CronEntryView is the masked, sanitized public representation of a cron entry.
type CronEntryView struct {
	ID            string `json:"id,omitempty"`
	Name          string `json:"name,omitempty"`
	Line          int    `json:"line"`
	Managed       bool   `json:"managed"`
	Schedule      string `json:"schedule"`
	SchedulePlain string `json:"schedule_plain"`
	Command       string `json:"command"`
	Hash          string `json:"hash"`
}

type systemCronArgs struct {
	Action           string `json:"action"`
	ID               string `json:"id,omitempty"`
	Hash             string `json:"hash,omitempty"`
	Line             *int   `json:"line,omitempty"`
	CrontabDigest    string `json:"crontab_digest,omitempty"`
	Name             string `json:"name,omitempty"`
	Schedule         string `json:"schedule,omitempty"`
	Command          string `json:"command,omitempty"`
	IncludeUnmanaged bool   `json:"include_unmanaged,omitempty"`
}

type cronReviewBinding struct {
	plan    systemcron.Plan
	expires time.Time
}

type systemCronTool struct {
	authority authority.Authority
	client    *systemcron.Client
	shellOpts shell.Options
	host      string
	outputCap int
	geteuid   func() int
	mu        sync.Mutex
	reviews   map[[sha256.Size]byte]cronReviewBinding
	apply     chan struct{}
}

var (
	_ Tool       = (*systemCronTool)(nil)
	_ Reviewer   = (*systemCronTool)(nil)
	_ Prechecker = (*systemCronTool)(nil)
)

// NewSystemCronManage builds system_cron_manage for the invoking user's crontab.
func NewSystemCronManage(cfg SystemCronConfig) (Tool, error) {
	if cfg.Authority == nil {
		return nil, errors.New("system_cron_manage: Authority is required")
	}
	home, wd := cfg.Home, cfg.WorkDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if wd == "" {
		wd, _ = os.Getwd()
	}
	if !filepath.IsAbs(wd) {
		return nil, errors.New("system_cron_manage: working directory must be absolute")
	}
	var set protected.Set
	if cfg.Protected != nil {
		set = *cfg.Protected
	} else if filepath.IsAbs(home) {
		set = protected.New(home)
	}
	if set.Home() == "" {
		return nil, errors.New("system_cron_manage: protected set with home directory is required")
	}
	client, err := systemcron.New(systemcron.Config{TrustedPath: cfg.TrustedPath, Binary: cfg.Binary, Env: cfg.Env, Timeout: cfg.Timeout, GOOS: cfg.GOOS})
	if err != nil {
		return nil, err
	}
	h, _ := os.Hostname()
	euidFn := cfg.geteuid
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	return &systemCronTool{
		authority: cfg.Authority, client: client, shellOpts: shell.Options{Dir: wd, Home: home, Protected: set, GOOS: cfg.GOOS},
		host: cmp.Or(strings.TrimSpace(cfg.Host), strings.TrimSpace(h), "localhost"), outputCap: cfg.OutputBytes,
		geteuid: euidFn, reviews: map[[sha256.Size]byte]cronReviewBinding{}, apply: make(chan struct{}, 1),
	}, nil
}

func (*systemCronTool) LocalReadOnly() bool { return false }

func (*systemCronTool) Name() string { return SystemCronManageName }
func (*systemCronTool) Description() string {
	return "Manage entries in the invoking user's OS crontab (current user only). Use only when the operator explicitly asks for OS/system crontab scheduling. " +
		"Actions: list (managed entries + unmanaged line count; include_unmanaged=true shows masked unmanaged lines), show (id, hash prefix >=8 hex, or 1-based line + crontab_digest), " +
		"add (name, schedule, single-line command without unescaped %), update (target + schedule + command, optional name), remove (target)."
}
func (*systemCronTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["action"],"properties":{` +
		`"action":{"type":"string","enum":["list","show","add","update","remove"]},` +
		`"id":{"type":"string","pattern":"^[0-9a-f]{12}$"},"hash":{"type":"string","pattern":"^[0-9a-f]{8,64}$"},` +
		`"line":{"type":"integer","minimum":1},"crontab_digest":{"type":"string","pattern":"^[0-9a-f]{64}$"},` +
		`"name":{"type":"string","minLength":3,"maxLength":64},"schedule":{"type":"string"},"command":{"type":"string"},"include_unmanaged":{"type":"boolean"}}}`)
}

func (t *systemCronTool) parse(raw json.RawMessage) (systemCronArgs, systemcron.Target, error) {
	var a systemCronArgs
	if err := decodeRecoveryStrict(raw, 64<<10, &a); err != nil {
		return a, systemcron.Target{}, fmt.Errorf("system_cron_manage arguments: %w", err)
	}
	target := systemcron.Target{ID: a.ID, Hash: a.Hash, CrontabDigest: a.CrontabDigest}
	if a.Line != nil {
		if *a.Line < 1 {
			return a, target, errors.New("line must be a 1-based line number (>= 1)")
		}
		target.Line = *a.Line
	}
	hasTarget := a.ID != "" || a.Hash != "" || a.Line != nil || a.CrontabDigest != ""
	switch a.Action {
	case "list":
		if hasTarget || a.Name != "" || a.Schedule != "" || a.Command != "" {
			return a, target, errors.New("list accepts only include_unmanaged")
		}
	case "show", "remove":
		if a.Name != "" || a.Schedule != "" || a.Command != "" || a.IncludeUnmanaged {
			return a, target, fmt.Errorf("%s accepts only a target selector", a.Action)
		}
		return a, target, systemcron.ValidateTarget(target)
	case "add":
		if hasTarget || a.IncludeUnmanaged {
			return a, target, errors.New("add accepts only name, schedule, and command")
		}
		return a, target, validateCronMutationArgs(a.Name, a.Schedule, a.Command, true)
	case "update":
		if a.IncludeUnmanaged {
			return a, target, errors.New("update does not accept include_unmanaged")
		}
		if err := systemcron.ValidateTarget(target); err != nil {
			return a, target, err
		}
		return a, target, validateCronMutationArgs(a.Name, a.Schedule, a.Command, false)
	default:
		return a, target, fmt.Errorf("unknown action %q", a.Action)
	}
	return a, target, nil
}

func validateCronMutationArgs(name, schedule, command string, nameReq bool) error {
	if nameReq || name != "" {
		if err := systemcron.ValidateName(name); err != nil {
			return err
		}
	}
	if _, err := systemcron.ValidateSchedule(schedule); err != nil {
		return err
	}
	_, err := systemcron.ValidateCommand(command)
	return err
}

// ClassifySystemCron evaluates a crontab mutation's policy effects and checks
// command via shell.AssessShellCommand under policy (shared by tool and CLI).
func ClassifySystemCron(policy sp.EffectivePolicy, opts shell.Options, action, subject, command string, isRoot bool) ([]sp.Effect, []string, error) {
	effects := []sp.Effect{{Setting: sp.SettingScheduledChanges, Target: subject, Detail: action + " entry in " + cronOwner(isRoot) + " (runs unattended after this session)"}}
	if isRoot {
		effects = append(effects, sp.Effect{Setting: sp.SettingPrivilegeEscalation, Target: "root-crontab", Detail: "modifies root's crontab (scheduled commands run as root)"})
	}
	if command == "" {
		return effects, nil, nil
	}
	a := shell.AssessShellCommand(systemcron.UnescapePercent(command), policy, opts)
	for _, eff := range a.Effects {
		eff.Detail, eff.Target = secrets.Mask(eff.Detail), secrets.Mask(eff.Target)
		effects = append(effects, eff)
	}
	if a.Blocked || a.Decision == sp.DecisionDeny {
		return effects, a.Reasons, &RefusalError{Tool: SystemCronManageName, Reason: secrets.Mask(cmp.Or(strings.Join(a.Reasons, "; "), "scheduled command denied by policy")), Cause: errCronCommandDenied}
	}
	return effects, a.Reasons, nil
}

func (t *systemCronTool) Precheck(raw json.RawMessage) error {
	a, target, err := t.parse(raw)
	if err != nil {
		return err
	}
	if !t.client.Supported() {
		return &RefusalError{Tool: SystemCronManageName, Reason: systemcron.ErrUnsupportedPlatform.Error(), Cause: systemcron.ErrUnsupportedPlatform}
	}
	if a.Action == "add" || a.Action == "update" {
		_, _, err = ClassifySystemCron(t.authority.Policy(), t.shellOpts, a.Action, cmp.Or(a.Name, cronTargetLabel(target)), a.Command, t.geteuid() == 0)
		return err
	}
	return nil
}

func (t *systemCronTool) Effects(raw json.RawMessage) ([]sp.Effect, error) {
	a, target, err := t.parse(raw)
	if err != nil {
		return nil, err
	}
	if !t.client.Supported() {
		return nil, &RefusalError{Tool: SystemCronManageName, Reason: systemcron.ErrUnsupportedPlatform.Error(), Cause: systemcron.ErrUnsupportedPlatform}
	}
	if a.Action == "list" || a.Action == "show" {
		return []sp.Effect{{Setting: sp.SettingReadCommands, Target: "crontab", Detail: "read " + cronOwner(t.geteuid() == 0) + " via unconfined crontab -l"}}, nil
	}
	effects, _, err := ClassifySystemCron(t.authority.Policy(), t.shellOpts, a.Action, cmp.Or(a.Name, cronTargetLabel(target)), a.Command, t.geteuid() == 0)
	return effects, err
}

func (t *systemCronTool) Review(ctx context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	a, target, err := t.parse(raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	isRoot := t.geteuid() == 0
	if a.Action == "list" || a.Action == "show" {
		effects, err := t.Effects(raw)
		if err != nil {
			return approval.EffectCard{}, err
		}
		return approval.EffectCard{Action: SystemCronManageName, Command: "crontab -l", Summary: "Read " + cronOwner(isRoot) + " via unconfined crontab -l", Target: approval.Target{Host: t.host}, Effects: effects, Reversibility: approval.Reversible, Tier: approval.Tier1}, nil
	}
	effects, reasons, err := ClassifySystemCron(t.authority.Policy(), t.shellOpts, a.Action, cmp.Or(a.Name, cronTargetLabel(target)), a.Command, isRoot)
	if err != nil {
		return approval.EffectCard{}, err
	}
	var plan systemcron.Plan
	switch a.Action {
	case "add":
		plan, err = t.client.PrepareAdd(ctx, a.Name, a.Schedule, a.Command)
	case "update":
		plan, err = t.client.PrepareUpdate(ctx, target, a.Schedule, a.Command, a.Name)
	case "remove":
		plan, err = t.client.PrepareRemove(ctx, target)
	}
	if err != nil {
		return approval.EffectCard{}, err
	}
	card := SystemCronCard(plan, effects, reasons, t.host, isRoot)
	t.bindReview(raw, plan)
	return card, nil
}

// SystemCronCard builds the shared approval.EffectCard for both tool and CLI.
func SystemCronCard(plan systemcron.Plan, effects []sp.Effect, reasons []string, host string, isRoot bool) approval.EffectCard {
	owner := cronOwner(isRoot)
	var subject, summary, cmdLine string
	var ch approval.Change
	switch plan.Action {
	case "add":
		subject, cmdLine = plan.Entry.Name, secrets.Mask(plan.Entry.Raw)
		summary = fmt.Sprintf("Add a scheduled command to %s: runs %s. Keeps running unattended after this session; reversible: remove entry id %s.", owner, systemcron.DescribeSchedule(plan.Entry.Schedule), plan.Entry.ID)
		ch = approval.Change{Kind: approval.ChangeSchedule, Subject: subject, Action: "add", After: cmdLine}
	case "update":
		subject, cmdLine = cronEntrySubject(plan.Entry), secrets.Mask(plan.Entry.Raw)
		summary = fmt.Sprintf("Update a scheduled command in %s: runs %s. Keeps running unattended after this session; reversible: revert or remove %s.", owner, systemcron.DescribeSchedule(plan.Entry.Schedule), cmp.Or(plan.Entry.ID, fmt.Sprintf("line %d", plan.Entry.Line)))
		ch = approval.Change{Kind: approval.ChangeSchedule, Subject: subject, Action: "update", Before: secrets.Mask(plan.Previous.Raw), After: cmdLine}
	case "remove":
		subject, cmdLine = cronEntrySubject(plan.Previous), secrets.Mask(plan.Previous.Raw)
		summary = fmt.Sprintf("Remove scheduled command %s from %s (ran %s); reversible: re-add the entry.", subject, owner, systemcron.DescribeSchedule(plan.Previous.Schedule))
		ch = approval.Change{Kind: approval.ChangeSchedule, Subject: subject, Action: "remove", Before: cmdLine}
	}
	if note := formatCronReasons(reasons); note != "" {
		summary += " Classifier: " + note + "."
	}
	card := approval.EffectCard{
		Action: SystemCronManageName, Summary: summary, Command: cmdLine,
		Target:  approval.Target{Host: cmp.Or(strings.TrimSpace(host), "localhost")},
		Changes: []approval.Change{ch}, Effects: effects, Reversibility: approval.Reversible, Tier: approval.Tier1,
	}
	if isRoot {
		card.Tier = approval.Tier2
	}
	card.SalientTarget = approval.SalientTarget(card)
	card.Tier = max(approval.EffectiveTier(card), approval.Tier1)
	return card
}

// bindReview / takeReview isolate the single-use Review -> Run binding behind
// one seam so a dispatcher-level binding can replace it cleanly.
func (t *systemCronTool) bindReview(raw json.RawMessage, plan systemcron.Plan) {
	key, now := sha256.Sum256(raw), time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, b := range t.reviews {
		if now.After(b.expires) || len(t.reviews) >= cronMaxReviews {
			delete(t.reviews, k)
		}
	}
	t.reviews[key] = cronReviewBinding{plan: plan, expires: now.Add(cronReviewTTL)}
}

func (t *systemCronTool) takeReview(raw json.RawMessage) (systemcron.Plan, bool) {
	key := sha256.Sum256(raw)
	t.mu.Lock()
	b, ok := t.reviews[key]
	delete(t.reviews, key)
	t.mu.Unlock()
	return b.plan, ok && !time.Now().After(b.expires)
}

func (t *systemCronTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	a, target, err := t.parse(raw)
	if err != nil {
		return Result{}, err
	}
	if err := t.Precheck(raw); err != nil {
		return Result{}, err
	}
	if a.Action == "list" || a.Action == "show" {
		snap, err := t.client.Read(ctx)
		if err != nil {
			return Result{}, err
		}
		if a.Action == "list" {
			return t.jsonResult(BuildCronList(snap, a.IncludeUnmanaged))
		}
		entry, err := systemcron.ResolveTarget(snap, target)
		if err != nil {
			return Result{}, err
		}
		return t.jsonResult(map[string]any{"entry": MaskCronEntry(entry), "crontab_digest": snap.Digest})
	}
	plan, ok := t.takeReview(raw)
	if !ok {
		return Result{}, errCronUnreviewed
	}
	select {
	case t.apply <- struct{}{}:
		defer func() { <-t.apply }()
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	err = t.client.Apply(ctx, plan)
	AuditSystemCronOutcome(ctx, t.authority, plan, err)
	if errors.Is(err, systemcron.ErrVerifyFailed) {
		res, mErr := t.jsonResult(map[string]any{"ok": false, "action": plan.Action, "error": secrets.Mask(err.Error())})
		if mErr != nil {
			return Result{}, mErr
		}
		res.Failed, res.FailDetail = true, secrets.Mask(err.Error())
		return res, nil
	}
	if err != nil {
		return Result{}, err
	}
	payload := map[string]any{"ok": true, "action": plan.Action, "crontab_digest": plan.NewDigest}
	if plan.Action == "remove" {
		payload["removed"] = MaskCronEntry(plan.Previous)
	} else {
		payload["entry"] = MaskCronEntry(plan.Entry)
	}
	return t.jsonResult(payload)
}

// AuditSystemCronOutcome records a masked crontab mutation outcome on auth.
func AuditSystemCronOutcome(ctx context.Context, auth authority.Authority, plan systemcron.Plan, err error) {
	decision := "applied"
	reason := fmt.Sprintf("crontab %s (%s)", plan.Action, secrets.Mask(cmp.Or(plan.Entry.Raw, plan.Previous.Raw)))
	if err != nil {
		decision = "failed"
		if errors.Is(err, systemcron.ErrCrontabChanged) {
			decision = "aborted"
		}
		reason += ": " + secrets.Mask(err.Error())
	}
	_ = auth.Audit(context.WithoutCancel(ctx), authority.AuditEvent{
		Kind: authority.AuditSystemCronOutcome, ActionKind: SystemCronManageName,
		Target:   secrets.Mask(cmp.Or(plan.Entry.ID, plan.Previous.ID, cronEntrySubject(plan.Entry), cronEntrySubject(plan.Previous))),
		Decision: decision, Reason: reason,
	})
}

func (t *systemCronTool) jsonResult(v any) (Result, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return Result{}, err
	}
	text := secrets.Mask(string(b))
	capBytes := cmp.Or(t.outputCap, t.authority.Policy().Int(sp.SettingMaxOutputBytes), 8192)
	if len(text) > capBytes {
		return Result{Output: clipHead(text, capBytes), Truncated: true}, nil
	}
	return Result{Output: text}, nil
}

// MaskCronEntry returns a masked, terminal-sanitized view of e.
func MaskCronEntry(e systemcron.Entry) CronEntryView {
	return CronEntryView{
		e.ID, secrets.Mask(termui.SanitizeLine(secrets.Mask(e.Name))), e.Line, e.Managed,
		e.Schedule, systemcron.DescribeSchedule(e.Schedule),
		secrets.Mask(termui.SanitizeLine(secrets.Mask(e.Command))), e.Hash,
	}
}

// BuildCronList builds the masked list payload shared by system_cron_manage and CLI.
func BuildCronList(snap systemcron.Snapshot, includeUnmanaged bool) map[string]any {
	managed, unmanaged := make([]CronEntryView, 0), make([]CronEntryView, 0)
	for _, e := range snap.Entries {
		if e.Managed {
			managed = append(managed, MaskCronEntry(e))
		} else if includeUnmanaged {
			unmanaged = append(unmanaged, MaskCronEntry(e))
		}
	}
	out := map[string]any{"entries": managed, "unmanaged_line_count": len(snap.UnmanagedLines), "crontab_digest": snap.Digest}
	if includeUnmanaged {
		lines := make([]systemcron.UnmanagedLine, len(snap.UnmanagedLines))
		for i, l := range snap.UnmanagedLines {
			lines[i] = systemcron.UnmanagedLine{Line: l.Line, Text: secrets.Mask(termui.SanitizeLine(secrets.Mask(l.Text)))}
		}
		out["unmanaged_lines"], out["unmanaged_entries"] = lines, unmanaged
	}
	return out
}

func cronOwner(isRoot bool) string {
	if isRoot {
		return "root's crontab"
	}
	return "your crontab"
}

func cronTargetLabel(t systemcron.Target) string {
	if t.Line > 0 {
		return cmp.Or(t.ID, t.Hash, "line-"+strconv.Itoa(t.Line))
	}
	return cmp.Or(t.ID, t.Hash, "crontab")
}

func cronEntrySubject(e systemcron.Entry) string {
	if e.Line > 0 {
		return cmp.Or(e.Name, e.ID, "line-"+strconv.Itoa(e.Line))
	}
	return cmp.Or(e.Name, e.ID, "crontab")
}

func formatCronReasons(reasons []string) string {
	var kept []string
	for _, r := range reasons {
		if r = strings.TrimSpace(secrets.Mask(r)); r != "" && !slices.Contains(kept, r) {
			kept = append(kept, r)
		}
	}
	return strings.Join(kept, "; ")
}
