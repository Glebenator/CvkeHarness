package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// systemdShowProperties is the fixed property list for "show". A bare
// systemctl show would dump Environment= and other secret-bearing settings.
const systemdShowProperties = "Id,Description,LoadState,ActiveState,SubState,UnitFileState,Result," +
	"MainPID,ExecMainStatus,NRestarts,ActiveEnterTimestamp,InactiveEnterTimestamp,FragmentPath,Type"

var serviceStates = map[string]bool{"active": true, "inactive": true, "failed": true, "running": true, "exited": true, "activating": true}

type serviceInspectArgs struct {
	Action string `json:"action"`
	Unit   string `json:"unit,omitempty"`
	Scope  string `json:"scope,omitempty"`
	State  string `json:"state,omitempty"`
}

type serviceInspectTool struct{ env *readEnv }

var (
	_ Prechecker = (*serviceInspectTool)(nil)
	_ Reviewer   = (*serviceInspectTool)(nil)
	_ Reviewer   = (*logInspectTool)(nil)
)

// NewServiceInspect returns the service_inspect tool: read-only service
// status through fixed-argv systemctl (Linux) or launchctl (macOS). It
// fails when no valid home directory is available (one configuration is
// shared by all typed read tools).
func NewServiceInspect(cfg ReadConfig) (Tool, error) {
	env, err := newReadEnv(cfg)
	if err != nil {
		return nil, err
	}
	return &serviceInspectTool{env: env}, nil
}

func (*serviceInspectTool) LocalReadOnly() bool { return true }

func (t *serviceInspectTool) Name() string { return "service_inspect" }

func (t *serviceInspectTool) Description() string {
	return "Inspect services without changing them. action=status|show|is_active need unit (systemd unit such as " +
		"nginx.service on Linux, launchd label on macOS); action=list_units lists services, optionally filtered by " +
		"state (systemd only). scope=user inspects your own user service manager (systemctl --user, launchd " +
		"gui/<uid>). On macOS only selected launchd fields are shown (state, pid, last exit code, program, " +
		"path, type, ...), never a job's environment or arguments. Unsupported on Windows."
}

func (t *serviceInspectTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["action"],"properties":{` +
		`"action":{"type":"string","enum":["status","show","is_active","list_units"]},` +
		`"unit":{"type":"string","description":"systemd unit name or launchd label."},` +
		`"scope":{"type":"string","enum":["system","user"],"description":"Default system."},` +
		`"state":{"type":"string","enum":["active","inactive","failed","running","exited","activating"],"description":"list_units filter (systemd only)."}}}`)
}

func (t *serviceInspectTool) parse(raw json.RawMessage) (serviceInspectArgs, error) {
	var a serviceInspectArgs
	if err := decodeReadArgs(raw, &a); err != nil {
		return a, err
	}
	switch a.Scope {
	case "", "system", "user":
	default:
		return a, errors.New(`scope must be "system" or "user"`)
	}
	switch a.Action {
	case "status", "show", "is_active":
		pattern := unitPattern
		if t.env.goos == "darwin" {
			pattern = launchdPattern
		}
		if !pattern.MatchString(a.Unit) {
			return a, fmt.Errorf("invalid or missing unit %q", a.Unit)
		}
		if a.State != "" {
			return a, errors.New("state is only valid with action=list_units")
		}
	case "list_units":
		if a.Unit != "" {
			return a, errors.New("unit is not valid with action=list_units")
		}
		if a.State != "" && !serviceStates[a.State] {
			return a, fmt.Errorf("invalid state %q", a.State)
		}
		if a.State != "" && t.env.goos != "linux" {
			return a, errors.New("state filter is only supported with systemd")
		}
	default:
		return a, errors.New("action must be status, show, is_active or list_units")
	}
	return a, nil
}

func (t *serviceInspectTool) Effects(raw json.RawMessage) ([]securitypolicy.Effect, error) {
	a, err := t.parse(raw)
	if err != nil {
		return nil, err
	}
	target := a.Unit
	if target == "" {
		target = "services"
	}
	effects := []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands, Detail: "inspect service (" + a.Action + ")", Target: target}}
	if argv := t.argv(a); argv != nil {
		return t.env.diagEffects(t.Name(), argv[0], effects)
	}
	return effects, nil
}

// Precheck refuses a call whose command cannot run confined while the
// sandbox mode is required, before any approval is sought (see
// Prechecker).
func (t *serviceInspectTool) Precheck(raw json.RawMessage) error {
	if err := t.env.ready(); err != nil {
		return err
	}
	a, err := t.parse(raw)
	if err != nil {
		return err
	}
	if argv := t.argv(a); argv != nil {
		_, err := t.env.route(t.Name(), argv[0])
		return err
	}
	return nil
}

// Review previews the exact fixed argv as a confined or UNCONFINED
// read-only diagnostic.
func (t *serviceInspectTool) Review(_ context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	if err := t.Precheck(raw); err != nil {
		return approval.EffectCard{}, err
	}
	a, _ := t.parse(raw)
	effects, err := t.Effects(raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	argv := t.argv(a)
	if argv == nil {
		card := approval.EffectCard{Action: t.Name(), Summary: "Unsupported on this OS; nothing runs", Effects: effects,
			Reversibility: approval.Reversible, Target: approval.Target{Host: "localhost"}}
		card.Tier = approval.MinimumTier(card)
		return card, nil
	}
	return t.env.diagCard(t.Name(), argv[0], argv, effects), nil
}

// argv builds the fixed command line for the configured OS.
func (t *serviceInspectTool) argv(a serviceInspectArgs) []string {
	switch t.env.goos {
	case "linux":
		argv := []string{"systemctl"}
		if a.Scope == "user" {
			argv = append(argv, "--user")
		}
		switch a.Action {
		case "status":
			return append(argv, "status", "--no-pager", "--full", "--lines=20", "--", a.Unit)
		case "show":
			return append(argv, "show", "--no-pager", "--property="+systemdShowProperties, "--", a.Unit)
		case "is_active":
			return append(argv, "is-active", "--", a.Unit)
		default:
			argv = append(argv, "list-units", "--no-pager", "--no-legend", "--plain", "--all", "--type=service")
			if a.State != "" {
				argv = append(argv, "--state="+a.State)
			}
			return argv
		}
	case "darwin":
		domain := "system"
		if a.Scope == "user" {
			domain = "gui/" + strconv.Itoa(os.Getuid())
		}
		if a.Action == "list_units" {
			if a.Scope == "user" {
				return []string{"launchctl", "list"}
			}
			return []string{"launchctl", "print", "system"}
		}
		return []string{"launchctl", "print", domain + "/" + a.Unit}
	}
	return nil
}

func (t *serviceInspectTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	return t.env.seal(t.run(ctx, raw))
}

func (t *serviceInspectTool) run(ctx context.Context, raw json.RawMessage) (Result, error) {
	if err := t.env.ready(); err != nil {
		return Result{}, err
	}
	a, err := t.parse(raw)
	if err != nil {
		return Result{}, err
	}
	argv := t.argv(a)
	if argv == nil {
		return t.env.notice(fmt.Sprintf("service_inspect: unsupported on this OS (%s); it supports systemd on Linux and launchd on macOS.", t.env.goos)), nil
	}
	var extraEnv []string
	if t.env.goos == "linux" && a.Scope == "user" {
		if extraEnv, err = userBusEnv(); err != nil {
			return Result{}, fmt.Errorf("service_inspect: %w", err)
		}
	}
	d, err := t.env.runDiagnostic(ctx, t.Name(), extraEnv, argv...)
	if err != nil {
		return Result{}, fmt.Errorf("service_inspect: %w", err)
	}
	body := d.out
	if t.env.goos == "darwin" {
		if body, err = launchdView(a, d); err != nil {
			return Result{}, fmt.Errorf("service_inspect: %w", err)
		}
	}
	// is-active exits non-zero for inactive units; that is an answer, not a
	// failure, so the status is reported alongside the output.
	body += d.statusLine(argv[0])
	if d.exitCode != 0 && d.status == "" {
		body += "\n[a non-zero status here is an answer (for example an inactive or unknown unit), not a tool failure]"
	}
	body += d.confinementNote()
	header := "$ " + strings.Join(argv, " ") + "\n"
	if !d.confined {
		header = "UNCONFINED\n" + header
	}
	res := d.mark(finish(header, body, d.truncated, false, t.env.outputBytes))
	if a.Action == "status" {
		// Both systemctl and launchctl status can carry service-controlled text.
		res.Taint = "service_inspect:status:" + a.Unit
	}
	return res, nil
}

// launchctl print dumps a job's environment, arguments, sockets and more.
// Only these top-level fields of a service are ever surfaced.
var launchdFields = map[string]bool{
	"state": true, "pid": true, "last exit code": true, "last terminating signal": true,
	"program": true, "path": true, "type": true, "domain": true, "active count": true,
	"runs": true, "forks": true, "execs": true, "spawn type": true, "immediate reason": true,
	"job state": true, "exit timeout": true, "minimum runtime": true,
}

var (
	launchdServiceHeader = regexp.MustCompile(`^(?:system|gui/\d+|user/\d+|login/\d+|pid/\d+)/[A-Za-z0-9._-]+ = \{$`)
	launchdDomainHeader  = regexp.MustCompile(`^(?:system|gui/\d+|user/\d+) = \{$`)
	launchdField         = regexp.MustCompile(`^([a-z][a-z ]{0,40}[a-z]) = ([[:print:]]{0,512})$`)
	launchdServiceRow    = regexp.MustCompile(`^(-|\d{1,10})\s+(-|-?\d{1,10}|\(\S{1,40}\))\s+([A-Za-z0-9][A-Za-z0-9._-]{0,254})$`)
	launchdListRow       = regexp.MustCompile(`^(-|\d{1,10})\t(-|-?\d{1,10})\t([A-Za-z0-9][A-Za-z0-9._-]{0,254})$`)
)

// errLaunchdShape is the fail-closed refusal for output the parser does not
// recognise: it is never shown, because it may carry the job's secrets.
var errLaunchdShape = errors.New("unrecognised launchctl output; refusing to show it (it may contain the job's environment or arguments)")

// launchdView reduces launchctl output to allowlisted content. A non-zero
// exit (service not found, not permitted) withholds the output and reports
// only the status.
func launchdView(a serviceInspectArgs, d diagnostic) (string, error) {
	if d.exitCode != 0 || d.status != "" {
		return "[launchctl output withheld]\n", nil
	}
	lines := strings.Split(strings.TrimRight(d.out, "\n"), "\n")
	switch {
	case a.Action == "list_units" && a.Scope == "user":
		return launchdList(lines)
	case a.Action == "list_units":
		return launchdDomainServices(lines)
	}
	fields, err := launchdService(lines)
	if err != nil {
		return "", err
	}
	if a.Action == "is_active" {
		for _, f := range fields {
			if f[0] == "state" {
				return "state = " + f[1] + "\n", nil
			}
		}
		return "", errLaunchdShape
	}
	var b strings.Builder
	for _, f := range fields {
		b.WriteString(f[0] + " = " + f[1] + "\n")
	}
	return b.String(), nil
}

// launchdBlocks walks launchctl's nested "key = {" ... "}" structure and
// calls visit for every line with its depth (the header is depth 0). It
// fails unless the first line matches header and the braces balance.
func launchdBlocks(lines []string, header *regexp.Regexp, visit func(depth int, line string)) error {
	if len(lines) == 0 || !header.MatchString(strings.TrimSpace(lines[0])) {
		return errLaunchdShape
	}
	depth := 1
	for _, raw := range lines[1:] {
		line := strings.TrimSpace(raw)
		if depth == 0 {
			if line != "" {
				return errLaunchdShape
			}
			continue
		}
		switch {
		case line == "}":
			depth--
		case strings.HasSuffix(line, " = {") || strings.HasSuffix(line, " => {"):
			visit(depth, line)
			depth++
		default:
			visit(depth, line)
		}
	}
	if depth != 0 {
		return errLaunchdShape
	}
	return nil
}

// launchdService keeps the allowlisted top-level fields of launchctl print
// <domain>/<label>.
func launchdService(lines []string) ([][2]string, error) {
	var fields [][2]string
	err := launchdBlocks(lines, launchdServiceHeader, func(depth int, line string) {
		if depth != 1 {
			return
		}
		if m := launchdField.FindStringSubmatch(line); m != nil && launchdFields[m[1]] {
			fields = append(fields, [2]string{m[1], m[2]})
		}
	})
	if err != nil || len(fields) == 0 {
		return nil, errLaunchdShape
	}
	return fields, nil
}

// launchdDomainServices keeps only the rows of the "services = {" block of
// launchctl print system.
func launchdDomainServices(lines []string) (string, error) {
	var b strings.Builder
	inServices, found := false, false
	err := launchdBlocks(lines, launchdDomainHeader, func(depth int, line string) {
		switch {
		case depth == 1:
			inServices = line == "services = {"
			found = found || inServices
		case depth == 2 && inServices:
			if m := launchdServiceRow.FindStringSubmatch(line); m != nil {
				fmt.Fprintf(&b, "%s\t%s\t%s\n", m[1], m[2], m[3])
			}
		}
	})
	if err != nil || !found {
		return "", errLaunchdShape
	}
	return "PID\tSTATUS\tLABEL\n" + b.String(), nil
}

// launchdList validates launchctl list's three-column table.
func launchdList(lines []string) (string, error) {
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "PID\tStatus\tLabel" {
		return "", errLaunchdShape
	}
	var b strings.Builder
	b.WriteString("PID\tSTATUS\tLABEL\n")
	omitted := 0
	for _, line := range lines[1:] {
		if m := launchdListRow.FindStringSubmatch(line); m != nil {
			fmt.Fprintf(&b, "%s\t%s\t%s\n", m[1], m[2], m[3])
		} else if line != "" {
			omitted++
		}
	}
	if omitted > 0 {
		fmt.Fprintf(&b, "[%d unrecognised rows omitted]\n", omitted)
	}
	return b.String(), nil
}
