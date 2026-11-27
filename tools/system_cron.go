package tools

import (
	"cmp"
	"context"
	"encoding/hex"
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
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	"github.com/glebenator/cvkeharness/internal/termui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/systemcron"
)

// SystemCronManageName is the exposed name of the user crontab tool.
const SystemCronManageName = "system_cron_manage"

const cronReviewTTL = authority.MaxGrantTTL + time.Minute

// cronTaint is the Result.Taint label of output that carries crontab lines
// the harness did not write (anyone running as the operator can edit them).
const cronTaint = "system_cron_manage:crontab"

var (
	errCronCommandDenied = errors.New("scheduled command is denied by security policy")
	errCronRecursion     = errors.New("scheduled command would start the harness itself")
	errCronUnreviewed    = errors.New("crontab mutation was not reviewed or its review expired; review it again")
	errCronChanged       = errors.New("the crontab changed after review; installation refused without merging; review again")
	errCronNotApproved   = errors.New("system_cron_manage not run: every crontab call needs a consumed operator approval and this call was not approved; nothing was read or changed")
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
	// Timeout bounds each crontab process. Default 10s.
	Timeout time.Duration
	// Mode is the effective sandbox mode (Config.EffectiveSandboxMode).
	// crontab is a set-ID program and never runs under Tier A, so list and
	// show are refused unless it is preferred (as log_inspect and
	// service_inspect refuse a diagnostic they cannot confine); unset means
	// required.
	Mode config.SandboxMode
	// Self lists the harness's own executable paths, which a scheduled
	// command must not invoke. Default: os.Executable and its resolved path.
	Self    []string
	geteuid func() int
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

// systemCronTool binds Run to the reviewed plan the way compose_manage and
// package_manage do: Review records sha256(BaseDigest:NewDigest) as the
// card's PlanDigest, the dispatcher hands the approved digest back through
// WithReviewedPlan, and Run prepares the plan again from a fresh read of
// the crontab and refuses unless it is the same plan.
type systemCronTool struct {
	planReviews
	authority authority.Authority
	client    *systemcron.Client
	shellOpts shell.Options
	host      string
	outputCap int
	mode      config.SandboxMode
	self      []string
	geteuid   func() int
	apply     chan struct{}
}

var (
	_ Tool          = (*systemCronTool)(nil)
	_ Reviewer      = (*systemCronTool)(nil)
	_ Prechecker    = (*systemCronTool)(nil)
	_ ApprovalFloor = (*systemCronTool)(nil)
)

// harnessSelf is the running harness's executable, as started and resolved.
var harnessSelf = sync.OnceValue(func() []string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return nil
	}
	return withResolved([]string{exe})
})

// withResolved returns the absolute paths, cleaned, followed by the path
// each resolves to where that differs.
func withResolved(paths []string) []string {
	var out []string
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			continue
		}
		out = append(out, filepath.Clean(p))
		if real, err := filepath.EvalSymlinks(p); err == nil && real != filepath.Clean(p) {
			out = append(out, real)
		}
	}
	return out
}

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
	client, err := systemcron.New(systemcron.Config{TrustedPath: cfg.TrustedPath, Binary: cfg.Binary, Env: cfg.Env, Timeout: cfg.Timeout, GOOS: cfg.GOOS,
		StateDir: filepath.Join(home, config.DirName)})
	if err != nil {
		return nil, err
	}
	h, _ := os.Hostname()
	euidFn := cfg.geteuid
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	self := withResolved(cfg.Self)
	if cfg.Self == nil {
		self = harnessSelf()
	}
	return &systemCronTool{
		authority: cfg.Authority, client: client, shellOpts: shell.Options{Dir: wd, Home: home, Protected: set, GOOS: cfg.GOOS},
		host: cmp.Or(strings.TrimSpace(cfg.Host), strings.TrimSpace(h), "localhost"), outputCap: cfg.OutputBytes,
		mode: cfg.Mode, self: self, geteuid: euidFn, apply: make(chan struct{}, 1),
	}, nil
}

func (*systemCronTool) LocalReadOnly() bool { return false }

func (*systemCronTool) Name() string { return SystemCronManageName }
func (*systemCronTool) Description() string {
	return "Manage entries in the invoking user's OS crontab (current user only). Use only when the operator explicitly asks for OS/system crontab scheduling. " +
		"Every call needs operator approval (crontab runs unconfined); add, update and remove need typed confirmation. A scheduled command must not run cvkeharness. " +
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
// A remove also declares a delete. A scheduled command that would start the
// harness itself is refused (see classifyCron).
func ClassifySystemCron(policy sp.EffectivePolicy, opts shell.Options, action, subject, command string, isRoot bool) ([]sp.Effect, []string, error) {
	return classifyCron(policy, opts, action, subject, command, isRoot, harnessSelf())
}

func classifyCron(policy sp.EffectivePolicy, opts shell.Options, action, subject, command string, isRoot bool, self []string) ([]sp.Effect, []string, error) {
	effects := []sp.Effect{{Setting: sp.SettingScheduledChanges, Target: subject, Detail: action + " entry in " + cronOwner(isRoot) + " (runs unattended after this session)"}}
	if action == "remove" {
		effects = append(effects, sp.Effect{Setting: sp.SettingFileDelete, Target: subject, Detail: "removes an entry from " + cronOwner(isRoot)})
	}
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
	if exe, ok := invokesHarness(a.Executables(), opts.Home, self); ok {
		return effects, a.Reasons, &RefusalError{Tool: SystemCronManageName, Cause: errCronRecursion,
			Reason: "the scheduled command runs the harness itself (" + secrets.Mask(termui.SanitizeLine(exe)) + "); a crontab entry must not start cvkeharness (use `cvkeharness jobs` for scheduled agent runs)"}
	}
	if a.Blocked || a.Decision == sp.DecisionDeny {
		return effects, a.Reasons, &RefusalError{Tool: SystemCronManageName, Reason: secrets.Mask(cmp.Or(strings.Join(a.Reasons, "; "), "scheduled command denied by policy")), Cause: errCronCommandDenied}
	}
	return effects, a.Reasons, nil
}

// invokesHarness reports the first of the classifier's executables (every
// command the scheduled line invokes, through env, nohup, exec, sh -c and
// the other wrappers) that is the harness: named cvkeharness, or a path
// (absolute, or relative to home, where cron runs) that is or resolves to
// one of self or to a file named cvkeharness.
func invokesHarness(executables []string, home string, self []string) (string, bool) {
	isHarness := func(p string) bool {
		base := strings.ToLower(filepath.Base(p))
		return strings.TrimSuffix(base, ".exe") == "cvkeharness"
	}
	for _, exe := range executables {
		if isHarness(exe) {
			return exe, true
		}
		if !strings.ContainsRune(exe, '/') {
			continue
		}
		p := exe
		if !filepath.IsAbs(p) {
			if home == "" {
				continue
			}
			p = filepath.Join(home, p)
		}
		candidates := []string{filepath.Clean(p)}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			candidates = append(candidates, real)
		}
		for _, c := range candidates {
			if isHarness(c) || slices.Contains(self, c) {
				return exe, true
			}
		}
	}
	return "", false
}

// readGate refuses list and show unless the sandbox mode is preferred:
// crontab cannot be confined, so in required mode (unattended by default)
// it is never run, and in preferred mode it runs only once approved.
func (t *systemCronTool) readGate() error {
	if t.mode == config.SandboxPreferred {
		return nil
	}
	return &RefusalError{Tool: SystemCronManageName, Cause: sandbox.ErrUnavailable,
		Reason: "crontab is a set-ID program that cannot run under Tier A confinement and the sandbox mode is required, so the crontab is not read"}
}

// RequiresApproval implements ApprovalFloor: no call runs on a policy allow
// alone. A read runs crontab unconfined; a change installs a command that
// cron runs unattended and unconfined.
func (t *systemCronTool) RequiresApproval(raw json.RawMessage) (bool, string) {
	a, _, err := t.parse(raw)
	switch {
	case err != nil:
		return true, "system_cron_manage needs approval"
	case a.Action == "list" || a.Action == "show":
		return true, "crontab -l runs UNCONFINED: " + unconfinedDetail
	}
	return true, "a crontab " + a.Action + " always needs operator approval: cron runs the scheduled command unattended and unconfined"
}

func (t *systemCronTool) Precheck(raw json.RawMessage) error {
	a, target, err := t.parse(raw)
	if err != nil {
		return err
	}
	if !t.client.Supported() {
		return &RefusalError{Tool: SystemCronManageName, Reason: systemcron.ErrUnsupportedPlatform.Error(), Cause: systemcron.ErrUnsupportedPlatform}
	}
	switch a.Action {
	case "list", "show":
		return t.readGate()
	case "add", "update":
		_, _, err = t.classify(a, target)
		return err
	}
	return nil
}

func (t *systemCronTool) classify(a systemCronArgs, target systemcron.Target) ([]sp.Effect, []string, error) {
	return classifyCron(t.authority.Policy(), t.shellOpts, a.Action, cmp.Or(a.Name, cronTargetLabel(target)), a.Command, t.geteuid() == 0, t.self)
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
		if err := t.readGate(); err != nil {
			return nil, err
		}
		return []sp.Effect{
			{Setting: sp.SettingReadCommands, Target: "crontab", Detail: "read " + cronOwner(t.geteuid() == 0) + " via crontab -l"},
			{Setting: sp.SettingUnknownCommands, Target: "crontab", Detail: unconfinedDetail},
		}, nil
	}
	effects, _, err := t.classify(a, target)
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
		return approval.EffectCard{Action: SystemCronManageName, Command: "crontab -l",
			Summary: "UNCONFINED read of " + cronOwner(isRoot) + " (crontab -l): " + unconfinedDetail,
			Target:  approval.Target{Host: t.host}, Effects: effects, Reversibility: approval.Reversible, Tier: approval.Tier1}, nil
	}
	effects, reasons, err := t.classify(a, target)
	if err != nil {
		return approval.EffectCard{}, err
	}
	plan, err := t.prepare(ctx, a, target)
	if err != nil {
		return approval.EffectCard{}, err
	}
	card := SystemCronCard(plan, effects, reasons, t.host, isRoot)
	digest, err := cronPlanDigest(plan)
	if err != nil {
		return approval.EffectCard{}, err
	}
	t.recordReview(raw, digest, time.Now().Add(cronReviewTTL))
	return card, nil
}

// prepare plans a mutation against a fresh read of the crontab. The plan is
// deterministic: the same request against the same crontab is the same plan.
func (t *systemCronTool) prepare(ctx context.Context, a systemCronArgs, target systemcron.Target) (systemcron.Plan, error) {
	switch a.Action {
	case "add":
		return t.client.PrepareAdd(ctx, a.Name, a.Schedule, a.Command)
	case "update":
		return t.client.PrepareUpdate(ctx, target, a.Schedule, a.Command, a.Name)
	case "remove":
		return t.client.PrepareRemove(ctx, target)
	}
	return systemcron.Plan{}, fmt.Errorf("unknown action %q", a.Action)
}

func cronPlanDigest(plan systemcron.Plan) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(plan.Digest())
	if err != nil || len(b) != len(out) {
		return out, errors.New("system_cron_manage: invalid plan digest")
	}
	copy(out[:], b)
	return out, nil
}

// SystemCronCard builds the shared approval.EffectCard for both tool and CLI.
// add and update are of unknown reversibility (Tier 2): once cron has run the
// command, removing the entry cannot undo what it did. The Command block
// shows the crontab line followed by the crontab environment it runs with;
// the summary (a capped single line) names the assignments that change what
// the command executes (cronEnvRisks).
func SystemCronCard(plan systemcron.Plan, effects []sp.Effect, reasons []string, host string, isRoot bool) approval.EffectCard {
	owner, runsAs := cronOwner(isRoot), "you"
	if isRoot {
		runsAs = "root"
	}
	unattended := "cron runs it as " + runsAs + " UNATTENDED and UNCONFINED, with no further approval, until it is removed."
	var subject, summary, line, undo string
	var ch approval.Change
	rev := approval.ReversibilityUnknown
	switch plan.Action {
	case "add":
		subject, line = plan.Entry.Name, secrets.Mask(plan.Entry.Raw)
		summary = fmt.Sprintf("Add to %s, run %s. %s", owner, systemcron.DescribeSchedule(plan.Entry.Schedule), unattended)
		undo = fmt.Sprintf("Remove entry id %s to stop future runs. Removing it does not undo runs that already happened.", plan.Entry.ID)
		ch = approval.Change{Kind: approval.ChangeSchedule, Subject: subject, Action: "add", After: line}
	case "update":
		subject, line = cronEntrySubject(plan.Entry), secrets.Mask(plan.Entry.Raw)
		summary = fmt.Sprintf("Replace a command in %s, run %s. %s", owner, systemcron.DescribeSchedule(plan.Entry.Schedule), unattended)
		undo = fmt.Sprintf("Update %s back to the Before line to restore it. Runs of the new command that already happened are not undone.", cmp.Or(plan.Entry.ID, fmt.Sprintf("line %d", plan.Entry.Line)))
		ch = approval.Change{Kind: approval.ChangeSchedule, Subject: subject, Action: "update", Before: secrets.Mask(plan.Previous.Raw), After: line}
	case "remove":
		subject, line = cronEntrySubject(plan.Previous), secrets.Mask(plan.Previous.Raw)
		summary = fmt.Sprintf("Remove scheduled command %s from %s (it ran %s).", subject, owner, systemcron.DescribeSchedule(plan.Previous.Schedule))
		if line == plan.Previous.Raw {
			rev = approval.Reversible
			undo = "Add the Before line (also returned in the result) again to restore future runs. Runs missed while it was absent do not happen."
		} else {
			undo = "The removed line holds values masked here and in the result; re-adding it needs the original text from your own records."
		}
		ch = approval.Change{Kind: approval.ChangeSchedule, Subject: subject, Action: "remove", Before: line}
	}
	if risks := cronEnvRisks(plan.Env); len(risks) > 0 {
		const shown = 5
		names := strings.Join(risks[:min(len(risks), shown)], ", ")
		if len(risks) > shown {
			names += fmt.Sprintf(" +%d more", len(risks)-shown)
		}
		if plan.Action == "remove" {
			summary += " The crontab sets " + names + " (non-default)."
		} else {
			summary += " Tier 2: the crontab sets " + names + " (non-default), changing what it runs."
		}
	}
	if note := formatCronReasons(reasons); note != "" {
		summary += " Classifier: " + note + "."
	}
	card := approval.EffectCard{
		Action: SystemCronManageName, Summary: summary, Command: line + formatCronEnv(plan.Env), Undo: undo,
		Target:  approval.Target{Host: cmp.Or(strings.TrimSpace(host), "localhost")},
		Changes: []approval.Change{ch}, Effects: effects, Reversibility: rev, Tier: approval.Tier2,
		PlanDigest: plan.Digest(),
	}
	card.SalientTarget = approval.SalientTarget(card)
	card.Tier = max(approval.EffectiveTier(card), approval.Tier2)
	return card
}

// cronEnvRisky reports whether an assignment changes what a scheduled
// command executes, or where its output goes: SHELL, PATH other than cron's
// defaults, BASH_ENV, ENV, LD_* and DYLD_* at all, a MAILTO with a pipe.
func cronEnvRisky(a systemcron.EnvAssignment) bool {
	switch {
	case a.Name == "SHELL":
		return a.Value != "/bin/sh"
	case a.Name == "PATH":
		return a.Value != "/usr/bin:/bin"
	case a.Name == "BASH_ENV", a.Name == "ENV", strings.HasPrefix(a.Name, "LD_"), strings.HasPrefix(a.Name, "DYLD_"):
		return true
	case a.Name == "MAILTO":
		return strings.Contains(a.Value, "|")
	}
	return false
}

// cronEnvRisks names the risky assignments in env.
func cronEnvRisks(env []systemcron.EnvAssignment) []string {
	var out []string
	for _, a := range env {
		if cronEnvRisky(a) {
			out = append(out, secrets.Mask(termui.SanitizeLine(a.Name)))
		}
	}
	return out
}

// formatCronEnv renders env, masked, as comment lines that follow the
// entry's line in the card's Command block ("" when env is empty).
func formatCronEnv(env []systemcron.EnvAssignment) string {
	if len(env) == 0 {
		return ""
	}
	const maxShown, maxValue = 16, 160
	var b strings.Builder
	b.WriteString("\n# crontab environment in effect for this entry (set above it):")
	for i, a := range env {
		if i == maxShown {
			fmt.Fprintf(&b, "\n#   (+%d more)", len(env)-maxShown)
			break
		}
		v := secrets.Mask(termui.SanitizeLine(secrets.Mask(a.Value)))
		if len(v) > maxValue {
			v = clipHead(v, maxValue) + "…"
		}
		b.WriteString("\n#   " + secrets.Mask(termui.SanitizeLine(a.Name)) + "=" + v)
		if cronEnvRisky(a) {
			b.WriteString("   <- non-default: changes what the command runs")
		}
	}
	return b.String()
}

func (t *systemCronTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	a, target, err := t.parse(raw)
	if err != nil {
		return Result{}, err
	}
	if err := t.Precheck(raw); err != nil {
		return Result{}, err
	}
	// The ApprovalFloor, enforced here too: only a call the dispatcher
	// approved (and whose grant it consumed) runs.
	if !grantRequired(ctx) {
		return Result{}, errCronNotApproved
	}
	if a.Action == "list" || a.Action == "show" {
		snap, err := t.client.Read(ctx)
		if err != nil {
			return Result{}, err
		}
		if a.Action == "list" {
			res, err := t.jsonResult(BuildCronList(snap, a.IncludeUnmanaged))
			if a.IncludeUnmanaged && len(snap.UnmanagedLines) > 0 {
				res.Taint = cronTaint
			}
			return res, err
		}
		entry, err := systemcron.ResolveTarget(snap, target)
		if err != nil {
			return Result{}, err
		}
		res, err := t.jsonResult(map[string]any{"entry": MaskCronEntry(entry), "crontab_digest": snap.Digest})
		if !entry.Managed {
			res.Taint = cronTaint
		}
		return res, err
	}
	review, ok := t.takeReview(ctx, raw)
	if !ok {
		return Result{}, errCronUnreviewed
	}
	select {
	case t.apply <- struct{}{}:
		defer func() { <-t.apply }()
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	// Prepare again from a fresh read: the plan installed is the reviewed
	// plan only if the crontab is byte-for-byte the one reviewed. Apply then
	// compares it once more (CAS) immediately before installing.
	plan, err := t.prepare(ctx, a, target)
	if errors.Is(err, systemcron.ErrNotFound) || errors.Is(err, systemcron.ErrAmbiguous) || errors.Is(err, systemcron.ErrDigestMismatch) {
		return Result{}, fmt.Errorf("%w: %v", errCronChanged, err)
	}
	if err != nil {
		return Result{}, err
	}
	if plan.Digest() != hex.EncodeToString(review.digest[:]) {
		return Result{}, errCronChanged
	}
	if !review.live() {
		return Result{}, errCronUnreviewed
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
	res, err := t.jsonResult(payload)
	if plan.Action == "remove" && !plan.Previous.Managed {
		res.Taint = cronTaint
	}
	return res, err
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
