package tools

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	serviceManageName    = "service_manage"
	verifyShowProperties = "Id,Names,LoadState,ActiveState,SubState,Result,UnitFileState,InvocationID"
	reviewQueryTimeout   = 3 * time.Second
)

var (
	invocationID          = regexp.MustCompile(`^[0-9a-f]{32}$`)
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
	Authority      authority.Authority // when set, takes precedence over Policy
	OutputBytes    int
	CommandTimeout time.Duration
	VerifyTimeout  time.Duration
	VerifyInterval time.Duration
	SelfUnit       string   // refused for stop/disable/restart; default cvkeharness.service
	Host           string   // Effect Card host override; default os.Hostname()
	TrustedPath    []string // fixed binary search dirs; empty uses proc.Resolve
	// SudoArgv optionally supplies a trusted elevation adapter.
	SudoArgv func(proc.Tier, []string) ([]string, error)
	GOOS     string // backend selector (linux, darwin, windows); default runtime.GOOS
}

type serviceManageArgs struct {
	Action string `json:"action"`
	Unit   string `json:"unit,omitempty"`
	Scope  string `json:"scope,omitempty"`
}

type serviceManageTool struct {
	constructed               bool
	trustedPath               []string
	policy                    func() securitypolicy.EffectivePolicy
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
	policy := func() securitypolicy.EffectivePolicy { return cfg.Policy }
	if cfg.Authority != nil {
		policy = cfg.Authority.Policy
	}
	if cfg.SudoArgv == nil {
		cfg.SudoArgv = proc.SudoArgv
	}
	t := &serviceManageTool{
		constructed: true, policy: policy, trustedPath: slices.Clone(cfg.TrustedPath),
		selfUnit: strings.TrimSpace(cfg.SelfUnit), host: strings.TrimSpace(cfg.Host), goos: strings.TrimSpace(cfg.GOOS),
		outputBytes: cfg.OutputBytes, cmdTimeout: cfg.CommandTimeout,
		verifyTimeout: cfg.VerifyTimeout, verifyInterval: cfg.VerifyInterval,
		geteuid: os.Geteuid, getuid: os.Getuid, sudoArgvFn: cfg.SudoArgv,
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
		t.outputBytes = policy().Int(securitypolicy.SettingMaxOutputBytes)
	}
	if t.outputBytes <= 0 {
		t.outputBytes = 8192
	}
	t.outputBytes = min(max(t.outputBytes, 512), 1<<20)
	if t.cmdTimeout <= 0 {
		if secs := policy().Int(securitypolicy.SettingTimeoutSeconds); secs > 0 {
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

func (*serviceManageTool) LocalReadOnly() bool { return false }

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
	"restart":       {"Restart", "Running state only: a restart cannot restore in-memory state or dropped connections", "active (running), new invocation", "state=running, new pid", []string{"kickstart", "-k"}, approval.Reversible},
	"reload":        {"Reload", "Restore the previous configuration, then reload the unit", "active (running)", "", nil, approval.Reversible},
	"start":         {"Start", "stop it again", "active (running)", "state=running", []string{"kickstart"}, approval.Reversible},
	"stop":          {"Stop", "Start the unit again to restore its running state; in-memory state and connections are lost", "inactive (dead)", "state=not running", []string{"kill", "SIGTERM"}, approval.Reversible},
	"enable":        {"Enable", "disable it again", "enabled", "enabled", []string{"enable"}, approval.Reversible},
	"disable":       {"Disable", "re-enable it", "disabled", "disabled", []string{"disable"}, approval.Reversible},
	"daemon-reload": {"Reload", "Restore the previous unit definitions and reload the manager again", "manager configuration reloaded", "", nil, approval.Reversible},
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
	if t.goos == "linux" && (strings.Contains(a.Unit, "@.") || strings.HasSuffix(a.Unit, "@")) {
		return refuse(a.Unit+" is a template unit; name an instance such as "+strings.Replace(a.Unit, "@", "@NAME", 1), errServiceRefused)
	}
	return t.listRefusal(a, a.Unit, []string{a.Unit})
}

// listRefusal applies the built-in refusals and services.deny to every
// name of the unit (its requested name, canonical Id and aliases), and
// services.allow to the requested name or the canonical Id.
func (t *serviceManageTool) listRefusal(a serviceManageArgs, id string, names []string) error {
	refuse := func(reason string) error {
		return &RefusalError{Tool: serviceManageName, Target: a.Unit, Reason: reason, Cause: errServiceRefused}
	}
	policy := t.policy()
	for _, name := range names {
		alias := ""
		if name != a.Unit {
			alias = " (" + a.Unit + " is an alias of " + id + ")"
		}
		if reason := t.builtinRefusal(serviceManageArgs{Action: a.Action, Unit: name, Scope: a.Scope}); reason != "" {
			return refuse(reason + alias)
		}
		if matchesServiceDeny(name, policy.List(securitypolicy.ListServiceDeny), t.goos) {
			return refuse(name + " is matched by services.deny" + alias)
		}
	}
	if allow := policy.List(securitypolicy.ListServiceAllow); len(allow) > 0 && !matchesServiceList(a.Unit, allow, t.goos) && !matchesServiceList(id, allow, t.goos) {
		return refuse(a.Unit + " is not in services.allow")
	}
	return nil
}

// identify resolves the unit as the service manager knows it before it is
// shown or changed: on systemd its canonical Id and every alias (Names),
// to which the refusal lists apply, and its load and unit-file state
// (masked, static, not-found units are refused for actions that cannot
// work on them). It returns the probe, which also records the state the
// action starts from.
func (t *serviceManageTool) identify(ctx context.Context, a serviceManageArgs, extraEnv []string) (unitProbe, error) {
	if a.Unit == "" {
		return unitProbe{}, nil
	}
	// The identity is required (a failed probe refuses), so it gets the
	// command timeout rather than the short display-only query timeout.
	qctx, cancel := context.WithTimeout(ctx, t.cmdTimeout)
	defer cancel()
	p, err := t.probeUnit(qctx, a, extraEnv)
	if t.goos != "linux" {
		return p, nil // launchd labels have no aliases; an unreadable state is shown as unknown
	}
	refuse := func(reason string) error {
		return &RefusalError{Tool: serviceManageName, Target: a.Unit, Reason: reason, Cause: errServiceRefused}
	}
	switch {
	case err != nil || !unitPattern.MatchString(p.id) || slices.ContainsFunc(p.names, func(n string) bool { return !unitPattern.MatchString(n) }):
		return p, refuse("could not resolve the unit's identity with systemctl show; nothing was changed")
	case p.load == "not-found":
		return p, refuse(a.Unit + " is not loaded (not-found)")
	case (p.load == "masked" || p.ufs == "masked" || p.ufs == "masked-runtime") && a.Action != "stop" && a.Action != "disable":
		return p, refuse(a.Unit + " is masked; unmask it in an operator session first")
	case (a.Action == "enable" || a.Action == "disable") && slices.Contains([]string{"static", "generated", "transient", "indirect"}, p.ufs):
		return p, refuse(fmt.Sprintf("%s is %s: it has no [Install] section of its own, so %s would change nothing", a.Unit, p.ufs, a.Action))
	}
	return p, t.listRefusal(a, p.id, append([]string{a.Unit, p.id}, p.names...))
}

// Built-in refusals: units whose state change could cut the operator off
// from the host (or the harness off from itself). They apply whatever the
// operator's lists say, to every name of the unit; changes to them belong
// in an operator session with out-of-band access.
var (
	// firewallUnits can cut off access when they start, restart, reload
	// or are enabled, as much as when they stop: every action is refused.
	firewallUnits = stringSet("ufw", "firewalld", "nftables", "iptables", "ip6tables", "netfilter-persistent", "shorewall", "csf", "lfd")
	// accessUnits carry the operator's session, network path or logging:
	// stop, restart and disable are refused.
	accessUnits = stringSet("ssh", "sshd", "systemd-logind", "dbus", "dbus-broker", "dbus-daemon", "systemd-journald",
		"networkmanager", "systemd-networkd", "systemd-resolved", "networking", "network", "wpa_supplicant",
		"tailscaled", "zerotier-one", "openvpn", "openvpn-client", "openvpn-server", "wg-quick", "strongswan", "ipsec",
		"user", "getty", "serial-getty", "autovt", "polkit", "com.openssh.sshd")
)

func stringSet(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, item := range items {
		m[item] = true
	}
	return m
}

func (t *serviceManageTool) builtinRefusal(a serviceManageArgs) string {
	lower := strings.ToLower(a.Unit)
	stem := unitStem(lower)
	switch stem {
	case "emergency", "rescue", "poweroff", "reboot", "halt", "shutdown", "kexec", "ctrl-alt-del", "exit":
		return a.Unit + " is a system power or recovery target"
	}
	if firewallUnits[stem] {
		return fmt.Sprintf("%s on firewall unit %s: this unit can cut off access. Change it through an operator session with out-of-band access", a.Action, a.Unit)
	}
	if a.Action != "stop" && a.Action != "disable" && a.Action != "restart" {
		return ""
	}
	if accessUnits[stem] || accessUnits[lower] {
		return fmt.Sprintf("%s on %s: this unit can cut off access, networking or logging. Change it through an operator session with out-of-band access", a.Action, a.Unit)
	}
	if t.goos == "linux" && strings.HasSuffix(lower, ".target") {
		return fmt.Sprintf("%s on target %s would change the state of every unit it pulls in", a.Action, a.Unit)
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

// matchesServiceDeny is the deny-side match, deliberately broader than the
// allow side: besides matchesServiceList, on Linux a denied name without a
// unit suffix covers that name with any suffix ("nginx" denies
// nginx.service, nginx.socket, nginx.timer, ...) and a denied template
// ("app@.service") covers every instance of it.
func matchesServiceDeny(unit string, patterns []string, goos string) bool {
	if matchesServiceList(unit, patterns, goos) {
		return true
	}
	if goos != "linux" {
		return false
	}
	base := unit
	for _, sfx := range systemdUnitSuffixes {
		if b, ok := strings.CutSuffix(unit, sfx); ok {
			base = b
			break
		}
	}
	for _, pat := range patterns {
		if strings.HasSuffix(pat, "*") {
			continue
		}
		if base == pat {
			return true
		}
		if head, rest, ok := strings.Cut(pat, "@"); ok && head != "" && (rest == "" || strings.HasPrefix(rest, ".")) {
			if inst, _, ok := strings.Cut(unit, "@"); ok && inst == head && strings.HasSuffix(unit, rest) {
				return true
			}
		}
	}
	return false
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
	target := t.serviceSubject(a)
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
	target := t.serviceSubject(a)
	before, summary := "current unit definitions on disk", fmt.Sprintf("Reload systemd unit definitions (%s scope)", a.Scope)
	via := ""
	if a.Unit != "" {
		var extraEnv []string
		if t.goos == "linux" && a.Scope == "user" {
			if extraEnv, err = userBusEnv(); err != nil {
				return approval.EffectCard{}, fmt.Errorf("service_manage: %w", err)
			}
		}
		p, err := t.identify(ctx, a, extraEnv)
		if err != nil {
			return approval.EffectCard{}, err
		}
		summary = fmt.Sprintf("%s %s (%s scope)", meta.verb, a.Unit, a.Scope)
		before = cmp.Or(p.summary, "unknown")
		if p.id != "" && p.id != target {
			via, target = target, p.id
			summary = fmt.Sprintf("%s %s, an alias of %s (%s scope)", meta.verb, a.Unit, p.id, a.Scope)
		}
	}
	after := meta.linuxAfter
	if t.goos == "darwin" {
		after = meta.darwinAfter
	}
	card := approval.EffectCard{
		Action: serviceManageName, Summary: summary, Command: shellJoin(argv), Undo: meta.undo,
		Target:  approval.Target{Host: t.host},
		Changes: []approval.Change{{Kind: approval.ChangeService, Subject: target, Via: via, Action: a.Action, Before: before, After: after}},
		Effects: t.effects(a), Reversibility: meta.rev, SalientTarget: target,
	}
	if s := approval.SalientTarget(card); s != "" {
		card.SalientTarget = s
	}
	card.Tier = approval.EffectiveTier(card)
	return card, nil
}

func (t *serviceManageTool) serviceSubject(a serviceManageArgs) string {
	if a.Unit == "" {
		return "systemd/" + a.Scope
	}
	if t.goos == "darwin" {
		return t.launchdTarget(a)
	}
	for _, suffix := range systemdUnitSuffixes {
		if strings.HasSuffix(a.Unit, suffix) {
			return a.Unit
		}
	}
	return a.Unit + ".service"
}

// resolveBinary finds name with proc.Resolve and returns the real path that
// is executed. On the default trusted PATH the binary must be system-owned:
// it runs with the operator's approval, often through sudo. An
// operator-configured TrustedPath is trusted as given.
func (t *serviceManageTool) resolveBinary(name string) (string, error) {
	if len(t.trustedPath) == 0 {
		r, err := proc.Resolve(name)
		if err != nil {
			return "", err
		}
		if !r.SystemOwned {
			return "", fmt.Errorf("service_manage: %s (%s) is not system-owned", name, r.RealPath)
		}
		return r.RealPath, nil
	}
	for _, dir := range t.trustedPath {
		if r, err := proc.Resolve(filepath.Join(dir, name)); err == nil {
			return r.RealPath, nil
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
	// The unit is resolved and checked again right before the change; the
	// probe is also the state a restart must move away from.
	before, err := t.identify(ctx, a, extraEnv)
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
	return t.verify(ctx, a, argv, extraEnv, before)
}

// restartEvidence reports whether p proves that a restart replaced the
// process that ran before ("" when it does), "inconclusive: ..." when the
// manager gave no evidence either way, or why p is still the old process.
func (t *serviceManageTool) restartEvidence(before, p unitProbe) string {
	if t.goos == "darwin" {
		switch {
		case before.pid == "" || before.active != "running":
			return "" // it was not running: running now is the evidence
		case p.pid == "":
			return "inconclusive: launchd reported no pid after the restart"
		case p.pid == before.pid:
			return "still the process from before the restart (pid " + p.pid + ")"
		}
		return ""
	}
	switch {
	case before.active != "active":
		return "" // a restart of an inactive unit starts it: active is the evidence
	case !invocationID.MatchString(before.invocation):
		return "inconclusive: systemd reported no InvocationID before the restart"
	case !invocationID.MatchString(p.invocation):
		return "inconclusive: systemd reported no InvocationID after the restart"
	case p.invocation == before.invocation:
		return "still the invocation from before the restart"
	}
	return ""
}

type unitProbe struct {
	summary, want string
	ok, failed    bool
	// invocation is systemd's InvocationID, pid launchd's PID ("" when
	// unknown); a restart must change it.
	invocation, pid string
	// id and names are systemd's canonical unit name and aliases.
	id                string
	names             []string
	load, active, ufs string
}

// probeTimeout is how long one state query may take: until ctx's deadline
// (the caller bounds it), else the short display query timeout.
func probeTimeout(ctx context.Context) time.Duration {
	if d, ok := ctx.Deadline(); ok {
		return max(time.Until(d), time.Millisecond)
	}
	return reviewQueryTimeout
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
	pr, err := t.runProc(ctx, argv, extraEnv, probeTimeout(ctx))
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
	p := unitProbe{summary: summary, invocation: m["InvocationID"], id: m["Id"], names: strings.Fields(m["Names"]), load: load, active: act, ufs: ufs}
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
	pr, err := t.runProc(ctx, []string{bin, "print", t.launchdTarget(a)}, nil, probeTimeout(ctx))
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
	p := unitProbe{summary: summary, pid: pid, active: state}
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

func (t *serviceManageTool) verify(ctx context.Context, a serviceManageArgs, argv, extraEnv []string, before unitProbe) (Result, error) {
	okRes := func(verified string) Result {
		what := strings.TrimSpace(a.Action + " " + a.Unit)
		return finish("", fmt.Sprintf("action: %s (%s scope)\ncommand: %s\nverified: %s\n", what, a.Scope, strings.Join(argv, " "), verified), false, false, t.outputBytes)
	}
	if a.Action == "daemon-reload" {
		// systemctl daemon-reload is synchronous; its zero exit is the
		// only evidence systemd offers.
		return okRes("systemd manager configuration reloaded (systemctl exited 0)"), nil
	}
	if t.goos == "darwin" && (a.Action == "enable" || a.Action == "disable") {
		return t.verifyLaunchdOverride(ctx, a, okRes)
	}
	// One hard deadline bounds the whole loop, probes included.
	vctx, cancel := context.WithTimeout(ctx, t.verifyTimeout)
	defer cancel()
	var last unitProbe
	var lastErr error
	inconclusive := ""
	settled := false
	for {
		p, err := t.probeUnit(vctx, a, extraEnv)
		if errors.Is(err, errLaunchdShape) {
			return failed(Result{}, "verification failed: unrecognised launchctl output"), fmt.Errorf("service_manage: %w", err)
		}
		if err == nil && a.Action == "restart" && p.ok {
			if why := t.restartEvidence(before, p); why != "" {
				p.ok, p.want = false, "a new process"
				if inconclusive = ""; strings.HasPrefix(why, "inconclusive") {
					inconclusive = why
				}
				if strings.Contains(why, "before the restart") && inconclusive != "" {
					// Nothing later can supply the missing starting point.
					return t.failWithJournal(ctx, a, extraEnv, p.summary, fmt.Sprintf("%s %s ran, but the restart is unverified (%s)", a.Action, a.Unit, inconclusive))
				}
			}
		}
		if err == nil {
			last, lastErr = p, nil
			switch {
			case p.ok && t.goos == "darwin" && a.Action == "stop" && !settled:
				// launchd relaunches a KeepAlive job right after a kill:
				// a stop holds only if it is still down one interval later.
				settled = true
			case p.ok:
				return okRes(p.summary), nil
			case p.failed:
				return t.failWithJournal(ctx, a, extraEnv, p.summary, fmt.Sprintf("verification failed for %s %s: expected %s, got %s", a.Action, a.Unit, p.want, p.summary))
			case settled && t.goos == "darwin" && a.Action == "stop":
				return t.failWithJournal(ctx, a, extraEnv, p.summary, fmt.Sprintf("launchd relaunched %s after the stop (%s); it is a KeepAlive job: disable it to keep it stopped", a.Unit, p.summary))
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return Result{}, context.Cause(ctx)
		case <-vctx.Done():
			desc := cmp.Or(last.summary, "unknown")
			if last.summary == "" && lastErr != nil {
				desc = lastErr.Error()
			}
			if inconclusive != "" {
				return t.failWithJournal(ctx, a, extraEnv, desc, fmt.Sprintf("%s %s ran, but the restart is unverified (%s)", a.Action, a.Unit, inconclusive))
			}
			return t.failWithJournal(ctx, a, extraEnv, desc, fmt.Sprintf("verification timed out after %s waiting for %s to become %s (last state: %s)", t.verifyTimeout, a.Unit, cmp.Or(last.want, "expected state"), desc))
		case <-time.After(t.verifyInterval):
		}
	}
}

// failed marks res as an action that ran but did not succeed.
func failed(res Result, detail string) Result {
	res.Failed, res.FailDetail = true, clipHead(detail, 160)
	return res
}

// verifyLaunchdOverride verifies launchctl enable/disable against the
// override launchd records, read with fixed argv
// (launchctl print-disabled <domain>) and a strict parser. A label missing
// from the list, or output the parser does not recognise, means the new
// state could not be verified, and the result says so.
func (t *serviceManageTool) verifyLaunchdOverride(ctx context.Context, a serviceManageArgs, okRes func(string) Result) (Result, error) {
	domain, _, _ := strings.Cut(t.launchdTarget(a), "/"+a.Unit)
	unverified := func(why string) (Result, error) {
		reason := fmt.Sprintf("%s %s ran, but its state could not be verified: %s", a.Action, a.Unit, why)
		return failed(finish("", "action: "+a.Action+" "+a.Unit+" ("+a.Scope+" scope)\nverified: no ("+why+")\n", false, false, t.outputBytes), reason),
			fmt.Errorf("service_manage: %s", reason)
	}
	bin, err := t.resolveBinary("launchctl")
	if err != nil {
		return unverified(err.Error())
	}
	pr, err := t.runProc(ctx, []string{bin, "print-disabled", domain}, nil, reviewQueryTimeout)
	if err != nil || pr.TimedOut || pr.Canceled || pr.ExitCode() != 0 {
		return unverified("launchctl print-disabled " + domain + " failed")
	}
	states, err := parseLaunchdDisabled(string(pr.Stdout))
	if err != nil {
		return unverified(err.Error())
	}
	state, ok := states[a.Unit]
	want := a.Action + "d"
	switch {
	case !ok:
		return unverified("launchctl print-disabled " + domain + " records no override for " + a.Unit)
	case state != want:
		reason := fmt.Sprintf("verification failed for %s %s: launchd records it as %s", a.Action, a.Unit, state)
		return failed(finish("", "action: "+a.Action+" "+a.Unit+" FAILED\nlast state: "+state+"\n", false, false, t.outputBytes), reason),
			fmt.Errorf("service_manage: %s", reason)
	}
	return okRes(want + " (launchctl print-disabled " + domain + ")"), nil
}

var launchdDisabledRow = regexp.MustCompile(`^"([A-Za-z0-9][A-Za-z0-9._-]{0,254})" => (enabled|disabled|true|false)$`)

// parseLaunchdDisabled parses launchctl print-disabled: blank lines, then
// one "disabled services = {" block of `"label" => enabled|disabled` rows
// (older releases print true for disabled and false for enabled), then
// "}". Anything else fails closed.
func parseLaunchdDisabled(out string) (map[string]string, error) {
	errShape := errors.New("unrecognised launchctl print-disabled output")
	states := map[string]string{}
	open, closed := false, false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
		case closed:
			return nil, errShape
		case !open && line == "disabled services = {":
			open = true
		case open && line == "}":
			closed = true
		case open:
			m := launchdDisabledRow.FindStringSubmatch(line)
			if m == nil {
				return nil, errShape
			}
			switch m[2] {
			case "true":
				m[2] = "disabled"
			case "false":
				m[2] = "enabled"
			}
			states[m[1]] = m[2]
		default:
			return nil, errShape
		}
	}
	if !closed {
		return nil, errShape
	}
	return states, nil
}

func (t *serviceManageTool) failWithJournal(ctx context.Context, a serviceManageArgs, extraEnv []string, lastState, reason string) (Result, error) {
	err := fmt.Errorf("service_manage: %s", secrets.Mask(reason))
	if t.goos != "linux" || a.Unit == "" {
		return failed(Result{}, secrets.Mask(reason)), err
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
	res := failed(finish(header, journalOut, trunc, true, t.outputBytes), secrets.Mask(reason))
	if tainted {
		res.Taint = "service_manage:journal:" + a.Unit
	}
	return res, err
}
