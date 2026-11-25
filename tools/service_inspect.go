package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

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

// NewServiceInspect returns the service_inspect tool: read-only service
// status through fixed-argv systemctl (Linux) or launchctl (macOS).
func NewServiceInspect(cfg ReadConfig) Tool { return &serviceInspectTool{env: newReadEnv(cfg)} }

func (t *serviceInspectTool) Name() string { return "service_inspect" }

func (t *serviceInspectTool) Description() string {
	return "Inspect services without changing them. action=status|show|is_active need unit (systemd unit such as " +
		"nginx.service on Linux, launchd label on macOS); action=list_units lists services, optionally filtered by " +
		"state (systemd only). scope=user inspects the user's service manager. Unsupported on Windows."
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
	return []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands, Detail: "inspect service (" + a.Action + ")", Target: target}}, nil
}

// argv builds the fixed command line for the configured OS.
func (t *serviceInspectTool) argv(a serviceInspectArgs) ([]string, error) {
	switch t.env.goos {
	case "linux":
		argv := []string{"systemctl"}
		if a.Scope == "user" {
			argv = append(argv, "--user")
		}
		switch a.Action {
		case "status":
			return append(argv, "status", "--no-pager", "--full", "--lines=20", "--", a.Unit), nil
		case "show":
			return append(argv, "show", "--no-pager", "--property="+systemdShowProperties, "--", a.Unit), nil
		case "is_active":
			return append(argv, "is-active", "--", a.Unit), nil
		default:
			argv = append(argv, "list-units", "--no-pager", "--no-legend", "--plain", "--all", "--type=service")
			if a.State != "" {
				argv = append(argv, "--state="+a.State)
			}
			return argv, nil
		}
	case "darwin":
		if a.State != "" {
			return nil, errors.New("state filter is only supported with systemd")
		}
		domain := "system"
		if a.Scope == "user" {
			domain = "gui/" + strconv.Itoa(os.Getuid())
		}
		if a.Action == "list_units" {
			if a.Scope == "user" {
				return []string{"launchctl", "list"}, nil
			}
			return []string{"launchctl", "print", "system"}, nil
		}
		return []string{"launchctl", "print", domain + "/" + a.Unit}, nil
	}
	return nil, nil
}

func (t *serviceInspectTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	a, err := t.parse(raw)
	if err != nil {
		return Result{}, err
	}
	argv, err := t.argv(a)
	if err != nil {
		return Result{}, err
	}
	if argv == nil {
		return Result{Output: fmt.Sprintf("service_inspect: unsupported on this OS (%s); it supports systemd on Linux and launchd on macOS.", t.env.goos)}, nil
	}
	d, err := t.env.runDiagnostic(ctx, argv...)
	if err != nil {
		return Result{}, fmt.Errorf("service_inspect: %w", err)
	}
	body := d.out
	if t.env.goos == "darwin" && a.Action == "is_active" {
		body = launchdState(body)
	}
	if d.exitCode != 0 {
		// is-active exits non-zero for inactive units; that is an answer,
		// not a failure, so report the status alongside the output.
		body += fmt.Sprintf("\n[%s exited with status %d]", argv[0], d.exitCode)
	}
	res := finish("$ "+strings.Join(argv, " ")+"\n", body, d.truncated, false, t.env.outputBytes)
	if t.env.goos == "linux" && a.Action == "status" {
		// systemctl status embeds recent journal lines.
		res.Taint = "service_inspect:status:" + a.Unit
	}
	return res, nil
}

// launchdState reduces launchctl print output to its state and pid lines.
func launchdState(out string) string {
	var keep []string
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "state = ") || strings.HasPrefix(trimmed, "pid = ") || strings.HasPrefix(trimmed, "last exit code = ") {
			keep = append(keep, trimmed)
		}
	}
	if len(keep) == 0 {
		return out
	}
	return strings.Join(keep, "\n") + "\n"
}
