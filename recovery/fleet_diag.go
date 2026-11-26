package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

// Typed remote read-only diagnostics. Each is one fleet-dispatch verb with
// strict argument classes, run on the target with fixed argv (systemd) or
// descriptor-relative safe reads (fingerprints), bounded, and validated,
// masked and truncated again on the controller. Nothing here writes.

// ServiceDiagnostic is a unit's state from "systemctl show".
type ServiceDiagnostic struct {
	Unit        string `json:"unit"`
	LoadState   string `json:"load_state"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	Result      string `json:"result,omitempty"`
	// SinceUnix is when the unit last entered the active state (0: never
	// or unknown).
	SinceUnix int64 `json:"since_unix,omitempty"`
	// Unrecognized names the fields ("sub_state", "result") holding a
	// well-formed value this harness does not know (a newer systemd), shown
	// for display. Load and active states, which the health gate reads, are
	// always from the known set.
	Unrecognized []string `json:"unrecognized,omitempty"`
}

// LogDiagnostic is a bounded tail of a unit's system journal. Lines are
// untrusted remote text: masked, stripped of controls, each cut to
// fleetMaxLogLine bytes.
type LogDiagnostic struct {
	Unit  string   `json:"unit"`
	Lines []string `json:"lines"`
}

// FileDiagnostic fingerprints a regular file inside the target's recovery
// roots. Its content never leaves the target.
type FileDiagnostic struct {
	Path       string `json:"path"`
	Exists     bool   `json:"exists"`
	Bytes      int64  `json:"bytes,omitempty"`
	Mode       uint32 `json:"mode,omitempty"`
	ModifiedNS int64  `json:"modified_ns,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

// FleetDiagnostic is one diagnostic's controller-validated result.
type FleetDiagnostic struct {
	Host   string `json:"host"`
	Verb   string `json:"verb"`
	Status string `json:"status"`
	Code   string `json:"code,omitempty"`
	// Detail is the target's bounded, masked explanation of a refusal;
	// display only.
	Detail  string             `json:"detail,omitempty"`
	Service *ServiceDiagnostic `json:"service,omitempty"`
	Logs    *LogDiagnostic     `json:"logs,omitempty"`
	File    *FileDiagnostic    `json:"file,omitempty"`
}

const (
	fleetMaxLogLine = 512
	fleetDiagWait   = 15 * time.Second
)

func closedSet(words string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(words) {
		out[w] = true
	}
	return out
}

// The systemd values a ServiceDiagnostic may carry.
var (
	loadStates   = closedSet("loaded not-found bad-setting error merged masked stub")
	activeStates = closedSet("active reloading inactive failed activating deactivating maintenance refreshing")
	subStates    = closedSet("dead condition start-pre start start-post running exited reload reload-signal reload-notify reload-post refresh-extensions stop stop-watchdog stop-sigterm stop-sigkill stop-post final-watchdog final-sigterm final-sigkill failed dead-before-auto-restart failed-before-auto-restart dead-resources-pinned auto-restart auto-restart-queued cleaning listening waiting elapsed plugged mounted active tentative mounting mounting-done remounting unmounting remounting-sigterm remounting-sigkill unmounting-sigterm unmounting-sigkill abandoned running start-chown")
	unitResults  = closedSet("success protocol timeout exit-code signal core-dump watchdog start-limit-hit resources oom-kill exec-condition condition-failed trigger-limit-hit skipped")
)

// systemdWord is the bounded class an unrecognized sub-state or result must
// match to be shown: lowercase letters, digits and '-', at most 64 bytes.
func systemdWord(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= 'a' && s[i] <= 'z' || s[i] >= '0' && s[i] <= '9' || s[i] == '-') {
			return false
		}
	}
	return true
}

// systemdTool is the first existing fixed path of a systemd utility.
func systemdTool(name string) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	for _, dir := range []string{"/usr/bin", "/bin"} {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0111 != 0 {
			return p
		}
	}
	return ""
}

// serveDiagnostic runs one diagnostic verb on this executor.
func (e *Engine) serveDiagnostic(ctx context.Context, c FleetCommand) FleetResponse {
	r := FleetResponse{Protocol: FleetProtocol, Status: FleetOK}
	var err error
	switch c.Verb {
	case FleetDiagService:
		r.Service, err = e.diagnoseService(ctx, c.Unit)
	case FleetDiagLogs:
		r.Logs, err = e.diagnoseLogs(ctx, c.Unit, c.Lines)
	case FleetDiagFingerprint:
		r.File, err = e.diagnoseFile(c.Path)
	}
	switch {
	case err == errDiagUnsupported:
		return FleetRefusal(FleetRefused, CodeUnsupported)
	case err == errOutputLimit:
		return FleetRefusal(FleetFailed, CodeOutputLimit)
	case err != nil:
		return fleetFailure(FleetFailed, CodeDiagFailed, err)
	}
	return r
}

var errDiagUnsupported = fmt.Errorf("diagnostic unsupported on this target")

// diagRun runs a systemd utility with fixed argv in UTC and the C locale.
func (e *Engine) diagRun(ctx context.Context, tool string, limit int, args ...string) ([]byte, error) {
	bin := systemdTool(tool)
	if bin == "" {
		return nil, errDiagUnsupported
	}
	c := e.command(proc.TierB, fleetDiagWait)
	c.stdoutCap, c.extraEnv = limit, []string{"TZ=UTC", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	return c.run(ctx, bin, args...)
}

func (e *Engine) diagnoseService(ctx context.Context, unit string) (*ServiceDiagnostic, error) {
	out, err := e.diagRun(ctx, "systemctl", 4<<10, "show", "--no-pager", "--property=LoadState,ActiveState,SubState,Result,ActiveEnterTimestamp", "--", unit)
	if err != nil {
		return nil, err
	}
	return parseServiceShow(unit, out)
}

// parseServiceShow reads the fixed properties of "systemctl show" (run in
// UTC and the C locale), each exactly once.
func parseServiceShow(unit string, out []byte) (*ServiceDiagnostic, error) {
	d := &ServiceDiagnostic{Unit: unit}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || seen[key] {
			return nil, fmt.Errorf("unexpected systemctl output")
		}
		seen[key] = true
		switch key {
		case "LoadState":
			d.LoadState = value
		case "ActiveState":
			d.ActiveState = value
		case "SubState":
			d.SubState = value
		case "Result":
			d.Result = value
		case "ActiveEnterTimestamp":
			if value != "" && value != "n/a" {
				t, err := time.Parse("Mon 2006-01-02 15:04:05 MST", value)
				if err != nil || t.Location().String() != "UTC" {
					return nil, fmt.Errorf("unexpected systemctl timestamp")
				}
				d.SinceUnix = t.Unix()
			}
		default:
			return nil, fmt.Errorf("unexpected systemctl property")
		}
	}
	return d, d.validate(unit)
}

func (d *ServiceDiagnostic) validate(unit string) error {
	if d == nil || d.Unit != unit || !loadStates[d.LoadState] || !activeStates[d.ActiveState] || !systemdWord(d.SubState) || (d.Result != "" && !systemdWord(d.Result)) || d.SinceUnix < 0 {
		return fmt.Errorf("service state outside the diagnostic protocol")
	}
	// Recomputed here: the target's opinion of what is unknown is not used.
	d.Unrecognized = nil
	if !subStates[d.SubState] {
		d.Unrecognized = append(d.Unrecognized, "sub_state")
	}
	if d.Result != "" && !unitResults[d.Result] {
		d.Unrecognized = append(d.Unrecognized, "result")
	}
	return nil
}

func (e *Engine) diagnoseLogs(ctx context.Context, unit string, lines int) (*LogDiagnostic, error) {
	out, err := e.diagRun(ctx, "journalctl", 4<<20, "--system", "--no-pager", "--quiet", "--output=json", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_PID", fmt.Sprintf("--lines=%d", lines), "--unit="+unit)
	if err != nil {
		return nil, err
	}
	return parseJournal(unit, out, lines)
}

// parseJournal reads "journalctl --output=json": one JSON object per
// record, so a multi-line message is one entry and continuations never use
// up the count. It keeps the newest lines records, each rendered as
// "<UTC time> <identifier>[<pid>]: <message>" and bounded by logLine.
// MESSAGE may be a string, a byte array (binary or invalid UTF-8) or null.
func parseJournal(unit string, out []byte, lines int) (*LogDiagnostic, error) {
	d := &LogDiagnostic{Unit: unit, Lines: []string{}}
	for _, raw := range bytes.Split(bytes.TrimRight(out, "\n"), []byte("\n")) {
		if len(raw) == 0 {
			continue
		}
		var rec map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("unexpected journalctl output")
		}
		field := func(name string) string {
			v, ok := rec[name]
			if !ok {
				return ""
			}
			var text string
			if json.Unmarshal(v, &text) == nil {
				return text
			}
			var data []byte
			var nums []int
			if json.Unmarshal(v, &nums) == nil {
				for _, n := range nums {
					if n >= 0 && n < 256 {
						data = append(data, byte(n))
					}
				}
			}
			return string(data)
		}
		usec, err := strconv.ParseInt(field("__REALTIME_TIMESTAMP"), 10, 64)
		if err != nil || usec < 0 {
			return nil, fmt.Errorf("unexpected journalctl record timestamp")
		}
		line := time.UnixMicro(usec).UTC().Format(time.RFC3339)
		if ident := field("SYSLOG_IDENTIFIER"); ident != "" {
			line += " " + ident
			if pid := field("_PID"); pid != "" {
				line += "[" + pid + "]"
			}
			line += ":"
		}
		line += " " + strings.Join(strings.Fields(field("MESSAGE")), " ")
		d.Lines = append(d.Lines, logLine(line))
	}
	if len(d.Lines) > lines {
		d.Lines = d.Lines[len(d.Lines)-lines:]
	}
	return d, nil
}

// logLine masks, strips controls and bounds one untrusted log line.
func logLine(s string) string {
	s = termui.SanitizeLine(secrets.Mask(s))
	if len(s) > fleetMaxLogLine {
		cut := fleetMaxLogLine
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}

// diagnoseFile fingerprints path under the same rules Prepare applies to a
// target path: inside a recovery root, outside every protected path,
// opened without following symlinks, verified handle, bounded size.
func (e *Engine) diagnoseFile(path string) (*FileDiagnostic, error) {
	if _, err := e.checkPath(path); err != nil {
		return nil, err
	}
	parent, err := parentFor(path)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	fp, _, err := readRegular(parent, filepath.Base(path), e.limits.MaxFileBytes)
	if err == nil && fp.Exists {
		err = e.verifyHandle(e.protectedIDs(), parent, path, fp)
	}
	if err != nil {
		return nil, err
	}
	d := &FileDiagnostic{Path: path, Exists: fp.Exists}
	if fp.Exists {
		d.Bytes, d.Mode, d.ModifiedNS, d.SHA256 = fp.Bytes, fp.Mode, fp.ModifiedNS, fp.SHA256
	}
	return d, nil
}

func (d *FileDiagnostic) validate(path string) error {
	if d == nil || d.Path != path {
		return fmt.Errorf("fingerprint outside the diagnostic protocol")
	}
	if d.Exists != hexID(d.SHA256, 64) || d.Bytes < 0 || d.Mode > 0777 || (!d.Exists && (d.Bytes != 0 || d.Mode != 0 || d.ModifiedNS != 0)) {
		return fmt.Errorf("fingerprint outside the diagnostic protocol")
	}
	return nil
}

// CheckFleetDiagnostic validates a diagnostic request's verb and argument
// classes (the target identity is filled in from the host's enrolment).
func CheckFleetDiagnostic(c FleetCommand) error {
	switch c.Verb {
	case FleetDiagService, FleetDiagLogs, FleetDiagFingerprint:
	default:
		return fmt.Errorf("unknown fleet diagnostic")
	}
	if c.Target != "" {
		return fmt.Errorf("the target identity comes from the host's enrolment")
	}
	c.Target = strings.Repeat("0", 64)
	if c.validate() != nil {
		return fmt.Errorf("invalid %s arguments: units are systemd unit names, lines 1..%d, paths clean absolute literal paths", c.Verb, FleetMaxLogLines)
	}
	return nil
}

// fleetHost returns the configured, non-controller host named name.
func (e *Engine) fleetHost(name string) (FleetHost, error) {
	for _, h := range e.fleet.Hosts {
		if h.Name == name && h.ExpectedTarget != e.target {
			return h, nil
		}
	}
	return FleetHost{}, fmt.Errorf("fleet host must be operator-configured and different from controller")
}

// FleetDiagnose runs one typed read-only diagnostic on an enrolled host
// over its pinned transport. The answer is validated against the
// diagnostic's closed sets, and every free-form string is masked and
// bounded again here: the target is not trusted to have done so.
func (e *Engine) FleetDiagnose(ctx context.Context, host string, c FleetCommand) (FleetDiagnostic, error) {
	out := FleetDiagnostic{Host: host, Verb: c.Verb}
	if err := CheckFleetDiagnostic(c); err != nil {
		return out, err
	}
	h, err := e.fleetHost(host)
	if err != nil {
		return out, err
	}
	plan, err := captureFleetHost(h)
	if err != nil {
		return out, err
	}
	return e.diagnose(ctx, plan, c)
}

// diagnose runs a validated diagnostic over the pinned transport plan.
func (e *Engine) diagnose(ctx context.Context, plan FleetHostPlan, c FleetCommand) (FleetDiagnostic, error) {
	out := FleetDiagnostic{Host: plan.Config.Name, Verb: c.Verb}
	r, err := e.fleetRequest(ctx, plan, c, nil)
	if err != nil {
		return out, err
	}
	out.Status, out.Code, out.Detail = r.Status, r.Code, boundedNote(r.Detail)
	if r.Operation != nil || r.Target != "" {
		return out, fmt.Errorf("target answered a diagnostic outside the protocol")
	}
	if r.Status != FleetOK {
		if r.Service != nil || r.Logs != nil || r.File != nil {
			return out, fmt.Errorf("target answered a diagnostic outside the protocol")
		}
		return out, nil
	}
	switch c.Verb {
	case FleetDiagService:
		if r.Logs != nil || r.File != nil || r.Service.validate(c.Unit) != nil {
			return out, fmt.Errorf("target answered a service diagnostic outside the protocol")
		}
		out.Service = r.Service
	case FleetDiagLogs:
		if r.Service != nil || r.File != nil || r.Logs == nil || r.Logs.Unit != c.Unit || len(r.Logs.Lines) > c.Lines {
			return out, fmt.Errorf("target answered a log diagnostic outside the protocol")
		}
		for i, line := range r.Logs.Lines {
			r.Logs.Lines[i] = logLine(line)
		}
		out.Logs = r.Logs
	case FleetDiagFingerprint:
		if r.Service != nil || r.Logs != nil || r.File.validate(c.Path) != nil {
			return out, fmt.Errorf("target answered a fingerprint outside the protocol")
		}
		out.File = r.File
	}
	return out, nil
}
