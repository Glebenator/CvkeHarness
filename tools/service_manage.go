package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	serviceManageName    = "service_manage"
	verifyShowProperties = "LoadState,ActiveState,SubState,Result,UnitFileState"
	reviewQueryTimeout   = 3 * time.Second
)

var (
	errServiceRefused     = errors.New("service action refused")
	errServiceUnsupported = errors.New("service_manage unsupported")
	errManageUnbuilt      = errors.New("service_manage used without NewServiceManage")
	systemdUnitSuffixes   = []string{".service", ".socket", ".target", ".timer", ".mount", ".automount", ".swap", ".path", ".slice", ".scope", ".device"}
)

// ServiceManageConfig configures service_manage. Policy supplies services.allow,
// services.deny (exact unit names or simple trailing-"*" prefixes; on Linux
// exact names without a unit-type suffix also match ".service"), and limits.
type ServiceManageConfig struct {
	Policy         securitypolicy.EffectivePolicy
	OutputBytes    int
	CommandTimeout time.Duration
	VerifyTimeout  time.Duration
	VerifyInterval time.Duration
	SelfUnit       string   // refused for stop/disable/restart; default cvkeharness.service
	Host           string   // Effect Card host override; default os.Hostname()
	TrustedPath    []string // fixed binary search dirs; empty uses proc.Resolve
	GOOS           string   // backend selector (linux, darwin, windows); default runtime.GOOS
}

type serviceManageArgs struct {
	Action string `json:"action"`
	Unit   string `json:"unit,omitempty"`
	Scope  string `json:"scope,omitempty"`
}

type serviceManageTool struct {
	constructed               bool
	allow, deny, trustedPath  []string
	selfUnit, host, goos      string
	outputBytes               int
	cmdTimeout, verifyTimeout time.Duration
	verifyInterval            time.Duration
	geteuid, getuid           func() int
	sudoArgvFn                func(proc.Tier, []string) ([]string, error)
}

var (
	_ Tool       = (*serviceManageTool)(nil)
	_ Reviewer   = (*serviceManageTool)(nil)
	_ Prechecker = (*serviceManageTool)(nil)
)

// NewServiceManage builds the service_manage tool: fixed-argv systemd (Linux)
// and launchd (macOS) lifecycle mutations with unit allow/deny lists, built-in
// critical-unit refusals, Effect Card previews, and post-action verification.
func NewServiceManage(cfg ServiceManageConfig) (Tool, error) {
	for _, dir := range cfg.TrustedPath {
		if !filepath.IsAbs(dir) {
			return nil, fmt.Errorf("service_manage: trusted path entry %q must be absolute", dir)
		}
	}
	t := &serviceManageTool{
		constructed: true, allow: cfg.Policy.List(securitypolicy.ListServiceAllow),
		deny: cfg.Policy.List(securitypolicy.ListServiceDeny), trustedPath: slices.Clone(cfg.TrustedPath),
		selfUnit: strings.TrimSpace(cfg.SelfUnit), host: strings.TrimSpace(cfg.Host), goos: strings.TrimSpace(cfg.GOOS),
		outputBytes: cfg.OutputBytes, cmdTimeout: cfg.CommandTimeout,
		verifyTimeout: cfg.VerifyTimeout, verifyInterval: cfg.VerifyInterval,
		geteuid: os.Geteuid, getuid: os.Getuid, sudoArgvFn: proc.SudoArgv,
	}
	if t.goos == "" {
		t.goos = runtime.GOOS
	}
	if t.selfUnit == "" {
		t.selfUnit = "cvkeharness.service"
	}
	if t.host == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			t.host = strings.TrimSpace(h)
		} else {
			t.host = "localhost"
		}
	}
	if t.outputBytes <= 0 {
		t.outputBytes = cfg.Policy.Int(securitypolicy.SettingMaxOutputBytes)
	}
	if t.outputBytes <= 0 {
		t.outputBytes = 8192
	}
	t.outputBytes = min(max(t.outputBytes, 512), 1<<20)
	if t.cmdTimeout <= 0 {
		if secs := cfg.Policy.Int(securitypolicy.SettingTimeoutSeconds); secs > 0 {
			t.cmdTimeout = time.Duration(secs) * time.Second
		} else {
			t.cmdTimeout = 30 * time.Second
		}
	}
	if t.verifyTimeout <= 0 {
		t.verifyTimeout = 10 * time.Second
	}
	if t.verifyInterval <= 0 {
		t.verifyInterval = 250 * time.Millisecond
	}
	return t, nil
}

func (*serviceManageTool) Name() string { return serviceManageName }
func (*serviceManageTool) Description() string {
	return "Manage local services via fixed-argv systemctl (Linux) or launchctl (macOS) with post-action state " +
		"verification. Actions: reload, restart, start, stop, enable, disable, daemon-reload (reload and " +
		"daemon-reload are Linux/systemd only; unsupported on Windows). scope is system (default) or user. " +
		"Operator services.deny and services.allow lists (exact names or simple trailing-* prefixes) and " +
		"built-in critical-unit protections are enforced before approval."
}
func (*serviceManageTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["action"],"properties":{` +
		`"action":{"type":"string","enum":["reload","restart","start","stop","enable","disable","daemon-reload"]},` +
		`"unit":{"type":"string","description":"systemd unit name (e.g. nginx.service) or launchd label. Required except for daemon-reload."},` +
		`"scope":{"type":"string","enum":["system","user"],"description":"Service manager scope: system (default) or user."}}}`)
}

type actionInfo struct {
	verb, undo, linuxAfter, darwinAfter string
	launchdArgs                         []string
	rev                                 approval.Reversibility
}

var serviceActionMeta = map[string]actionInfo{
	"restart":       {"Restart", "restart or stop it", "active (running)", "state=running", []string{"kickstart", "-k"}, approval.Reversible},
	"reload":        {"Reload", "reload again", "active (running)", "", nil, approval.Reversible},
	"start":         {"Start", "stop it again", "active (running)", "state=running", []string{"kickstart"}, approval.Reversible},
	"stop":          {"Stop", "start it again", "inactive (dead)", "state=not running", []string{"kill", "SIGTERM"}, approval.Recoverable},
	"enable":        {"Enable", "disable it again", "enabled", "enabled", []string{"enable"}, approval.Reversible},
	"disable":       {"Disable", "re-enable it", "disabled", "disabled", []string{"disable"}, approval.Reversible},
	"daemon-reload": {"Reload", "", "manager configuration reloaded", "", nil, approval.Reversible},
}

func (t *serviceManageTool) parse(raw json.RawMessage) (serviceManageArgs, error) {
	if t == nil || !t.constructed {
		return serviceManageArgs{}, errManageUnbuilt
	}
	var a serviceManageArgs
	if err := decodeReadArgs(raw, &a); err != nil {
		return a, err
	}
	if a.Scope == "" {
		a.Scope = "system"
	} else if a.Scope != "system" && a.Scope != "user" {
		return a, errors.New(`scope must be "system" or "user"`)
	}
	if _, ok := serviceActionMeta[a.Action]; !ok {
		return a, errors.New("action must be reload, restart, start, stop, enable, disable, or daemon-reload")
	}
	if a.Action == "daemon-reload" {
		if a.Unit != "" {
			return a, errors.New("unit is not valid with action=daemon-reload")
		}
		return a, nil
	}
	pat := unitPattern
	if t.goos == "darwin" {
		pat = launchdPattern
	}
	if !pat.MatchString(a.Unit) {
		return a, fmt.Errorf("invalid or missing unit %q", a.Unit)
	}
	return a, nil
}

func (t *serviceManageTool) needsSudo(a serviceManageArgs) bool {
	return (t.goos == "linux" || t.goos == "darwin") && a.Scope == "system" && t.geteuid() != 0
}

// Precheck refuses unsupported OSes/actions, built-in critical units, and
// services.deny / services.allow violations before any approval card is shown.
func (t *serviceManageTool) Precheck(raw json.RawMessage) error {
	a, err := t.parse(raw)
	if err != nil {
		return err
	}
	refuse := func(reason string, cause error) error {
		return &RefusalError{Tool: serviceManageName, Target: a.Unit, Reason: reason, Cause: cause}
	}
	switch {
	case t.goos == "darwin" && (a.Action == "reload" || a.Action == "daemon-reload"):
		return refuse(fmt.Sprintf("action %q has no launchd equivalent on macOS", a.Action), errServiceUnsupported)
	case t.goos != "linux" && t.goos != "darwin":
		return refuse(fmt.Sprintf("service_manage is unsupported on this OS (%s)", t.goos), errServiceUnsupported)
	case a.Unit == "":
		return nil
	}
	if reason := t.builtinRefusal(a); reason != "" {
		return refuse(reason, errServiceRefused)
	}
	if matchesServiceList(a.Unit, t.deny, t.goos) {
		return refuse(a.Unit+" is matched by services.deny", errServiceRefused)
	}
	if len(t.allow) > 0 && !matchesServiceList(a.Unit, t.allow, t.goos) {
		return refuse(a.Unit+" is not in services.allow", errServiceRefused)
	}
	return nil
}

func (t *serviceManageTool) builtinRefusal(a serviceManageArgs) string {
	lower := strings.ToLower(a.Unit)
	stem := unitStem(lower)
	switch stem {
	case "emergency", "rescue", "poweroff", "reboot", "halt", "shutdown", "kexec":
		return a.Unit + " is a system power or recovery target"
	}
	if a.Action != "stop" && a.Action != "disable" && a.Action != "restart" {
		return ""
	}
	if stem == "ssh" || stem == "sshd" || lower == "com.openssh.sshd" {
		return fmt.Sprintf("%s on %s is refused: use the recovery tool, which has a rollback watchdog", a.Action, a.Unit)
	}
	switch stem {
	case "systemd-logind", "dbus", "dbus-broker", "dbus-daemon", "systemd-journald":
		return fmt.Sprintf("%s on critical system unit %s could sever operator access or logging", a.Action, a.Unit)
	}
	if self := strings.ToLower(t.selfUnit); lower == self || stem == unitStem(self) {
		return fmt.Sprintf("%s on the harness's own unit (%s) would terminate CvkeHarness", a.Action, a.Unit)
	}
	return ""
}

func unitStem(lower string) string {
	for _, sfx := range systemdUnitSuffixes {
		if base, ok := strings.CutSuffix(lower, sfx); ok {
			lower = base
			break
		}
	}
	if head, _, ok := strings.Cut(lower, "@"); ok && head != "" {
		return head
	}
	return lower
}

// matchesServiceList matches exact names and simple trailing-"*" prefixes.
// On Linux, exact names canonicalize bare units to ".service".
func matchesServiceList(unit string, patterns []string, goos string) bool {
	canon := func(u string) string {
		if goos != "linux" {
			return u
		}
		for _, sfx := range systemdUnitSuffixes {
			if strings.HasSuffix(u, sfx) {
				return u
			}
		}
		return u + ".service"
	}
	cu := canon(unit)
	for _, pat := range patterns {
		if p, ok := strings.CutSuffix(pat, "*"); ok {
			if strings.HasPrefix(unit, p) || strings.HasPrefix(cu, p) {
				return true
			}
		} else if unit == pat || cu == canon(pat) {
			return true
		}
	}
	return false
}

func (t *serviceManageTool) effects(a serviceManageArgs) []securitypolicy.Effect {
	target := a.Unit
	if target == "" {
		target = "systemd"
	}
	eff := []securitypolicy.Effect{{Setting: securitypolicy.SettingServiceChanges, Detail: fmt.Sprintf("%s service (%s scope)", a.Action, a.Scope), Target: target}}
	if t.needsSudo(a) {
		eff = append(eff, securitypolicy.Effect{Setting: securitypolicy.SettingPrivilegeEscalation, Detail: "elevate via sudo -n for system service manager", Target: target})
	}
	return eff
}

func (t *serviceManageTool) Effects(raw json.RawMessage) ([]securitypolicy.Effect, error) {
	a, err := t.parse(raw)
	if err != nil {
		return nil, err
	}
	return t.effects(a), nil
}

// Review previews the exact argv, live before-state, expected after-state,
// reversibility, and Tier as an Effect Card without mutating state.
func (t *serviceManageTool) Review(ctx context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	if err := t.Precheck(raw); err != nil {
		return approval.EffectCard{}, err
	}
	a, _ := t.parse(raw)
	argv, _, err := t.execArgv(a)
	if err != nil {
		return approval.EffectCard{}, err
	}
	meta := serviceActionMeta[a.Action]
	target, before, summary := a.Unit, "current unit definitions on disk", fmt.Sprintf("Reload systemd unit definitions (%s scope; reversible)", a.Scope)
	if target == "" {
		target = "systemd"
	} else {
		summary = fmt.Sprintf("%s %s (%s scope; undo: %s)", meta.verb, a.Unit, a.Scope, meta.undo)
		before = "unknown"
		qctx, cancel := context.WithTimeout(ctx, reviewQueryTimeout)
		var extraEnv []string
		var eerr error
		if t.goos == "linux" && a.Scope == "user" {
			extraEnv, eerr = userBusEnv()
		}
		if eerr == nil {
			if p, perr := t.probeUnit(qctx, a, extraEnv); perr == nil && p.summary != "" {
				before = p.summary
			}
		}
		cancel()
	}
	after := meta.linuxAfter
	if t.goos == "darwin" {
		after = meta.darwinAfter
	}
	card := approval.EffectCard{
		Action: serviceManageName, Summary: summary, Command: strings.Join(argv, " "),
		Target:  approval.Target{Host: t.host},
		Changes: []approval.Change{{Kind: approval.ChangeService, Subject: target, Action: a.Action, Before: before, After: after}},
		Effects: t.effects(a), Reversibility: meta.rev, SalientTarget: target,
	}
	if s := approval.SalientTarget(card); s != "" {
		card.SalientTarget = s
	}
	card.Tier = approval.EffectiveTier(card)
	return card, nil
}

func (t *serviceManageTool) resolveBinary(name string) (string, error) {
	if len(t.trustedPath) == 0 {
		r, err := proc.Resolve(name)
		return r.RealPath, err
	}
	for _, dir := range t.trustedPath {
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", fmt.Errorf("%s not found in trusted path %s", name, strings.Join(t.trustedPath, string(os.PathListSeparator)))
}

func (t *serviceManageTool) launchdTarget(a serviceManageArgs) string {
	if a.Scope == "user" {
		return "gui/" + strconv.Itoa(t.getuid()) + "/" + a.Unit
	}
	return "system/" + a.Unit
}

func (t *serviceManageTool) execArgv(a serviceManageArgs) (argv, rawCmd []string, err error) {
	if t.goos == "linux" {
		bin, err := t.resolveBinary("systemctl")
		if err != nil {
			return nil, nil, err
		}
		rawCmd = []string{bin}
		if a.Scope == "user" {
			rawCmd = append(rawCmd, "--user")
		}
		rawCmd = append(rawCmd, a.Action, "--no-pager", "--no-ask-password")
		if a.Unit != "" {
			rawCmd = append(rawCmd, "--", a.Unit)
		}
	} else {
		bin, err := t.resolveBinary("launchctl")
		if err != nil {
			return nil, nil, err
		}
		rawCmd = append(append([]string{bin}, serviceActionMeta[a.Action].launchdArgs...), t.launchdTarget(a))
	}
	if !t.needsSudo(a) {
		return rawCmd, rawCmd, nil
	}
	if argv, err = t.sudoArgvFn(proc.TierB, append([]string{"sudo"}, rawCmd...)); err != nil {
		return nil, nil, fmt.Errorf("service_manage sudo: %w", err)
	}
	return argv, rawCmd, nil
}

func (t *serviceManageTool) runProc(ctx context.Context, argv, extraEnv []string, timeout time.Duration) (*proc.Result, error) {
	env, err := proc.Env(proc.TierB, proc.EnvOptions{})
	if err != nil {
		return nil, err
	}
	defer env.Cleanup()
	vars := env.Vars
	if len(t.trustedPath) > 0 {
		vars = setEnv(vars, "PATH", strings.Join(t.trustedPath, string(os.PathListSeparator)))
	}
	for _, kv := range diagEnvFixed {
		vars = setEnv(vars, kv[0], kv[1])
	}
	for _, kv := range extraEnv {
		k, v, _ := strings.Cut(kv, "=")
		vars = setEnv(vars, k, v)
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env, cmd.Dir = vars, string(filepath.Separator)
	return proc.Run(ctx, proc.Options{Tier: proc.TierB, Timeout: timeout, StdoutCap: t.outputBytes + maskSlack, StderrCap: 8192}, cmd)
}

func (t *serviceManageTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	res, err := t.run(ctx, raw)
	limit := 8192
	if t != nil && t.outputBytes > 0 {
		limit = t.outputBytes
	}
	if len(res.Output) > limit {
		res.Output, res.Truncated = clipHead(secrets.Mask(res.Output), limit-len(truncationNote))+truncationNote, true
	}
	if err != nil && len(err.Error()) > limit {
		err = &cappedError{msg: clipHead(secrets.Mask(err.Error()), limit-len(" [truncated]")) + " [truncated]", err: err}
	}
	return res, err
}

func (t *serviceManageTool) run(ctx context.Context, raw json.RawMessage) (Result, error) {
	if err := t.Precheck(raw); err != nil {
		return Result{}, err
	}
	a, _ := t.parse(raw)
	var extraEnv []string
	if t.goos == "linux" && a.Scope == "user" {
		var err error
		if extraEnv, err = userBusEnv(); err != nil {
			return Result{}, fmt.Errorf("service_manage: %w", err)
		}
	}
	argv, rawCmd, err := t.execArgv(a)
	if err != nil {
		return Result{}, err
	}
	pr, err := t.runProc(ctx, argv, extraEnv, t.cmdTimeout)
	if err != nil {
		return Result{}, fmt.Errorf("service_manage: %w", err)
	}
	if t.needsSudo(a) && (errors.Is(pr.Stages[0].Err, proc.ErrSudoPassword) || errors.Is(proc.SudoFailure(pr.Stderr), proc.ErrSudoPassword)) {
		return Result{}, fmt.Errorf("%w; sudoers rule: <user> ALL=(root) NOPASSWD: %s", proc.ErrSudoPassword, strings.Join(rawCmd, " "))
	}
	if pr.TimedOut {
		return t.failWithJournal(ctx, a, extraEnv, "", fmt.Sprintf("command timed out after %s", t.cmdTimeout))
	}
	if pr.Canceled {
		return Result{}, context.Cause(ctx)
	}
	if pr.ExitCode() != 0 {
		msg := fmt.Sprintf("%s %s exited with status %d", argv[0], a.Action, pr.ExitCode())
		if detail := strings.TrimSpace(string(pr.Stderr)); detail != "" && t.goos != "darwin" {
			msg += ": " + detail
		}
		return t.failWithJournal(ctx, a, extraEnv, "", msg)
	}
	return t.verify(ctx, a, argv, extraEnv)
}

type unitProbe struct {
	summary, want string
	ok, failed    bool
}

func (t *serviceManageTool) probeUnit(ctx context.Context, a serviceManageArgs, extraEnv []string) (unitProbe, error) {
	if t.goos == "darwin" {
		return t.probeLaunchd(ctx, a)
	}
	bin, err := t.resolveBinary("systemctl")
	if err != nil {
		return unitProbe{}, err
	}
	argv := []string{bin}
	if a.Scope == "user" {
		argv = append(argv, "--user")
	}
	argv = append(argv, "show", "--no-pager", "--property="+verifyShowProperties, "--", a.Unit)
	pr, err := t.runProc(ctx, argv, extraEnv, reviewQueryTimeout)
	if err != nil || pr.TimedOut || pr.Canceled || pr.ExitCode() != 0 {
		return unitProbe{}, errors.New("systemctl show failed")
	}
	m := make(map[string]string, 5)
	for _, line := range strings.Split(string(pr.Stdout), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			m[k] = v
		}
	}
	act, sub, res, ufs, load := m["ActiveState"], m["SubState"], m["Result"], m["UnitFileState"], m["LoadState"]
	summary := "not-found"
	if load != "not-found" {
		if summary = act; summary == "" {
			summary = "unknown"
		}
		if sub != "" {
			summary += " (" + sub + ")"
		}
		if ufs != "" {
			summary += ", " + ufs
		}
		if res != "" && res != "success" {
			summary += ", result=" + res
		}
	}
	p := unitProbe{summary: summary}
	switch a.Action {
	case "start", "restart", "reload":
		p.ok, p.failed, p.want = act == "active", act == "failed" || load == "not-found", "active"
	case "stop":
		p.ok, p.failed, p.want = act == "inactive" && res != "failed", act == "failed" || res == "failed", "inactive"
	case "enable":
		p.ok, p.failed, p.want = ufs == "enabled" || ufs == "enabled-runtime", load == "not-found", "enabled"
	case "disable":
		p.ok, p.failed, p.want = ufs == "disabled", load == "not-found", "disabled"
	}
	return p, nil
}

func (t *serviceManageTool) probeLaunchd(ctx context.Context, a serviceManageArgs) (unitProbe, error) {
	bin, err := t.resolveBinary("launchctl")
	if err != nil {
		return unitProbe{}, err
	}
	pr, err := t.runProc(ctx, []string{bin, "print", t.launchdTarget(a)}, nil, reviewQueryTimeout)
	if err != nil || pr.TimedOut || pr.Canceled {
		return unitProbe{}, errors.New("launchctl print failed")
	}
	if pr.ExitCode() == 113 {
		return unitProbe{summary: "not loaded", ok: a.Action == "stop" || a.Action == "enable" || a.Action == "disable", want: "running"}, nil
	}
	if pr.ExitCode() != 0 {
		return unitProbe{}, fmt.Errorf("launchctl print exited with status %d", pr.ExitCode())
	}
	fields, err := launchdService(strings.Split(strings.TrimRight(string(pr.Stdout), "\n"), "\n"))
	if err != nil {
		return unitProbe{}, err
	}
	var state, pid string
	for _, f := range fields {
		if f[0] == "state" {
			state = f[1]
		} else if f[0] == "pid" {
			pid = f[1]
		}
	}
	summary := "state=" + state
	if state == "" {
		summary = "state=unknown"
	}
	if pid != "" {
		summary += " (pid " + pid + ")"
	}
	p := unitProbe{summary: summary}
	switch a.Action {
	case "start", "restart":
		p.ok, p.want = state == "running", "running"
	case "stop":
		p.ok, p.want = state != "" && state != "running", "not running"
	default:
		p.ok = true
	}
	return p, nil
}

func (t *serviceManageTool) verify(ctx context.Context, a serviceManageArgs, argv, extraEnv []string) (Result, error) {
	okRes := func(verified string) Result {
		what := strings.TrimSpace(a.Action + " " + a.Unit)
		return finish("", fmt.Sprintf("action: %s (%s scope)\ncommand: %s\nverified: %s\n", what, a.Scope, strings.Join(argv, " "), verified), false, false, t.outputBytes)
	}
	if a.Action == "daemon-reload" {
		return okRes("systemd manager configuration reloaded"), nil
	}
	if t.goos == "darwin" && (a.Action == "enable" || a.Action == "disable") {
		p, err := t.probeUnit(ctx, a, nil)
		if err != nil {
			return Result{}, fmt.Errorf("service_manage: %s %s verification failed: %w", a.Action, a.Unit, err)
		}
		return okRes(a.Action + "d (" + p.summary + ")"), nil
	}
	deadline := time.Now().Add(t.verifyTimeout)
	var last unitProbe
	var lastErr error
	for {
		p, err := t.probeUnit(ctx, a, extraEnv)
		if errors.Is(err, errLaunchdShape) {
			return Result{}, fmt.Errorf("service_manage: %w", err)
		}
		if err == nil {
			last, lastErr = p, nil
			if p.ok {
				return okRes(p.summary), nil
			}
			if p.failed {
				return t.failWithJournal(ctx, a, extraEnv, p.summary, fmt.Sprintf("verification failed for %s %s: expected %s, got %s", a.Action, a.Unit, p.want, p.summary))
			}
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			desc, want := last.summary, last.want
			if desc == "" && lastErr != nil {
				desc = lastErr.Error()
			}
			if desc == "" {
				desc = "unknown"
			}
			if want == "" {
				want = "expected state"
			}
			return t.failWithJournal(ctx, a, extraEnv, desc, fmt.Sprintf("verification timed out after %s waiting for %s to become %s (last state: %s)", t.verifyTimeout, a.Unit, want, desc))
		}
		select {
		case <-ctx.Done():
			return Result{}, context.Cause(ctx)
		case <-time.After(t.verifyInterval):
		}
	}
}

func (t *serviceManageTool) failWithJournal(ctx context.Context, a serviceManageArgs, extraEnv []string, lastState, reason string) (Result, error) {
	err := fmt.Errorf("service_manage: %s", secrets.Mask(reason))
	if t.goos != "linux" || a.Unit == "" {
		return Result{}, err
	}
	var journalOut string
	var tainted, trunc bool
	if bin, berr := t.resolveBinary("journalctl"); berr == nil {
		argv := []string{bin}
		if a.Scope == "user" {
			argv = append(argv, "--user")
		}
		argv = append(argv, "-u", a.Unit, "-n", "20", "--no-pager")
		if pr, perr := t.runProc(ctx, argv, extraEnv, reviewQueryTimeout); perr == nil && !pr.TimedOut && !pr.Canceled {
			if raw := strings.TrimSpace(string(pr.Stdout)); raw != "" {
				journalOut, tainted, trunc = untrustedHeader("journalctl "+a.Unit)+raw+untrustedFooter+"\n", true, pr.StdoutTruncated
			}
		}
	}
	header := fmt.Sprintf("action: %s %s (%s scope) FAILED\n", a.Action, a.Unit, a.Scope)
	if lastState != "" {
		header += "last state: " + lastState + "\n"
	}
	res := finish(header, journalOut, trunc, true, t.outputBytes)
	if tainted {
		res.Taint = "service_manage:journal:" + a.Unit
	}
	return res, err
}
