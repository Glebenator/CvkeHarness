package recovery

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The fleet wire protocol. A controller reaches a target only through one
// SSH session per request, and the target's authorized_keys entry forces
// every session into "cvkeharness recovery fleet-dispatch" (see
// FleetEnrollLine). The dispatcher reads the client's requested command
// from SSH_ORIGINAL_COMMAND and accepts it only when it is, byte for byte,
// one line of this closed grammar:
//
//	cvke-fleet/1 identity
//	cvke-fleet/1 prepare <target>                       (plan JSON on stdin)
//	cvke-fleet/1 inspect|apply|recover <target> <id> <digest>
//	cvke-fleet/1 diag-service <target> <unit>
//	cvke-fleet/1 diag-logs <target> <unit> <lines>
//	cvke-fleet/1 diag-fingerprint <target> <path>
//
// Fields are separated by exactly one ASCII space. <target> is the 64-hex
// executor identity the controller expects (the target refuses any other),
// <id> 32 hex, <digest> 64 hex (lowercase), <unit> a systemd unit name,
// <lines> a decimal 1..FleetMaxLogLines without leading zeros, <path> a clean
// absolute path of literal characters. No quoting, escaping, globbing or
// variable exists in the grammar, nothing in it is ever given to a shell,
// and a command parses only if formatting the result reproduces it exactly.
const (
	FleetProtocol = "cvke-fleet/1"

	FleetIdentity        = "identity"
	FleetPrepare         = "prepare"
	FleetInspect         = "inspect"
	FleetApply           = "apply"
	FleetRecover         = "recover"
	FleetDiagService     = "diag-service"
	FleetDiagLogs        = "diag-logs"
	FleetDiagFingerprint = "diag-fingerprint"

	// FleetMaxCommand bounds SSH_ORIGINAL_COMMAND.
	FleetMaxCommand = 1280
	// FleetMaxPayload bounds the prepare plan read from stdin.
	FleetMaxPayload = 8 << 20
	// FleetMaxResponse bounds the single JSON response a target writes.
	FleetMaxResponse = 16 << 20
	// FleetMaxLogLines bounds diag-logs.
	FleetMaxLogLines = 200
)

// FleetCommand is one parsed request. Unused fields are empty.
type FleetCommand struct {
	Verb   string
	Target string
	ID     string
	Digest string
	Unit   string
	Lines  int
	Path   string
}

// fleetArity is the number of fields after the verb.
var fleetArity = map[string]int{
	FleetIdentity: 0, FleetPrepare: 1, FleetInspect: 3, FleetApply: 3, FleetRecover: 3,
	FleetDiagService: 2, FleetDiagLogs: 3, FleetDiagFingerprint: 2,
}

var errFleetCommand = fmt.Errorf("not a fleet protocol command")

// ParseFleetCommand accepts exactly the grammar above and nothing else.
func ParseFleetCommand(s string) (FleetCommand, error) {
	if len(s) == 0 || len(s) > FleetMaxCommand {
		return FleetCommand{}, errFleetCommand
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' && s[i] != ' ' || s[i] >= 0x7f {
			return FleetCommand{}, errFleetCommand
		}
	}
	f := strings.Split(s, " ")
	if len(f) < 2 || f[0] != FleetProtocol {
		return FleetCommand{}, errFleetCommand
	}
	n, ok := fleetArity[f[1]]
	if !ok || len(f) != n+2 {
		return FleetCommand{}, errFleetCommand
	}
	c := FleetCommand{Verb: f[1]}
	args := f[2:]
	if n > 0 {
		c.Target = args[0]
	}
	switch c.Verb {
	case FleetInspect, FleetApply, FleetRecover:
		c.ID, c.Digest = args[1], args[2]
	case FleetDiagService, FleetDiagLogs:
		c.Unit = args[1]
		if c.Verb == FleetDiagLogs {
			lines, err := strconv.Atoi(args[2])
			if err != nil {
				return FleetCommand{}, errFleetCommand
			}
			c.Lines = lines
		}
	case FleetDiagFingerprint:
		c.Path = args[1]
	}
	if c.validate() != nil || c.String() != s {
		return FleetCommand{}, errFleetCommand
	}
	return c, nil
}

// validate checks every field against its class.
func (c FleetCommand) validate() error {
	n, ok := fleetArity[c.Verb]
	if !ok || (n > 0) != hexID(c.Target, 64) || (n == 0 && c.Target != "") {
		return errFleetCommand
	}
	ref := c.Verb == FleetInspect || c.Verb == FleetApply || c.Verb == FleetRecover
	unit := c.Verb == FleetDiagService || c.Verb == FleetDiagLogs
	switch {
	case ref != (hexID(c.ID, 32) && hexID(c.Digest, 64)), !ref && (c.ID != "" || c.Digest != ""):
		return errFleetCommand
	case unit != fleetUnit(c.Unit), !unit && c.Unit != "":
		return errFleetCommand
	case (c.Verb == FleetDiagLogs) != (c.Lines >= 1 && c.Lines <= FleetMaxLogLines), c.Verb != FleetDiagLogs && c.Lines != 0:
		return errFleetCommand
	case (c.Verb == FleetDiagFingerprint) != fleetPath(c.Path), c.Verb != FleetDiagFingerprint && c.Path != "":
		return errFleetCommand
	}
	return nil
}

// String formats c in the grammar's single canonical spelling.
func (c FleetCommand) String() string {
	f := []string{FleetProtocol, c.Verb}
	if c.Target != "" {
		f = append(f, c.Target)
	}
	for _, s := range []string{c.ID, c.Digest, c.Unit, c.Path} {
		if s != "" {
			f = append(f, s)
		}
	}
	if c.Lines != 0 {
		f = append(f, strconv.Itoa(c.Lines))
	}
	return strings.Join(f, " ")
}

// fleetUnit is the systemd unit-name class (the same one the local typed
// read tools use): it never begins with "-" and is passed as --unit=/after
// "--", so it can never be read as an option.
func fleetUnit(s string) bool {
	if len(s) < 1 || len(s) > 255 || !alnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !alnum(s[i]) && !strings.ContainsRune(":_.@-", rune(s[i])) {
			return false
		}
	}
	return true
}

func alnum(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' }

// Response statuses and codes: the closed sets a controller accepts.
const (
	FleetOK      = "ok"
	FleetRefused = "refused"
	FleetFailed  = "failed"
)

// Fleet response codes.
const (
	CodeNoCommand       = "no_command"
	CodeBadCommand      = "bad_command"
	CodeUnavailable     = "executor_unavailable"
	CodeTargetMismatch  = "target_mismatch"
	CodeBadPayload      = "bad_payload"
	CodePayloadTooLarge = "payload_too_large"
	CodeNotFound        = "not_found"
	CodeDigestMismatch  = "digest_mismatch"
	CodeUnsupportedPlan = "unsupported_plan"
	CodeNotAuthorized   = "not_authorized"
	CodePrepareRefused  = "prepare_refused"
	CodeOperationFailed = "operation_failed"
	CodeUnsupported     = "unsupported"
	CodeDiagFailed      = "diagnostic_failed"
	CodeOutputLimit     = "output_limit"
	// CodePolicyDenied: the target's own security policy denies the change.
	CodePolicyDenied = "policy_denied"
	// CodeLocalApproval: the target's policy asks for approval and no
	// operator is present on the target. The target delegates fleet changes
	// only with remote.mutations: allow; otherwise its operator confirms
	// locally ("recovery apply|recover <id> --confirm <digest>").
	CodeLocalApproval = "local_approval_required"
)

// FleetAuthError is a FleetAuthorizer's typed refusal: Code
// (CodePolicyDenied or CodeLocalApproval) goes on the wire; Reason is a
// bounded display note.
type FleetAuthError struct{ Code, Reason string }

func (e *FleetAuthError) Error() string { return e.Reason }

// fleetAuthHint explains an authorization code for the controller's
// operator. It is derived from the typed code only, never from remote text.
func fleetAuthHint(code string) string {
	switch code {
	case CodePolicyDenied:
		return "the target's own security policy denies this change"
	case CodeLocalApproval:
		return "the target's policy asks for approval and no operator is present there: set remote.mutations: allow in the target's security policy to delegate fleet changes to enrolled controllers, or have the target's operator confirm it locally with 'cvkeharness recovery apply|recover <id> --confirm <digest>'"
	}
	return ""
}

// FleetCodeError is a target's typed refusal or failure of one verb, as
// the controller reports it.
type FleetCodeError struct{ Status, Verb, Code string }

func (e *FleetCodeError) Error() string {
	msg := "target " + e.Status + " " + e.Verb + ": " + e.Code
	if hint := fleetAuthHint(e.Code); hint != "" {
		msg += " (" + hint + ")"
	}
	return msg
}

// authRefusal reports a target refusing before it ran anything because its
// own policy did not authorize the request.
func authRefusal(err error) bool {
	var ce *FleetCodeError
	return errors.As(err, &ce) && ce.Status == FleetRefused && (ce.Code == CodePolicyDenied || ce.Code == CodeLocalApproval)
}

var fleetCodes = map[string]bool{
	CodeNoCommand: true, CodeBadCommand: true, CodeUnavailable: true, CodeTargetMismatch: true,
	CodeBadPayload: true, CodePayloadTooLarge: true, CodeNotFound: true, CodeDigestMismatch: true,
	CodeUnsupportedPlan: true, CodeNotAuthorized: true, CodePrepareRefused: true, CodeOperationFailed: true,
	CodeUnsupported: true, CodeDiagFailed: true, CodeOutputLimit: true, CodePolicyDenied: true, CodeLocalApproval: true,
}

// FleetResponse is the one JSON value a target writes per session.
type FleetResponse struct {
	Protocol string `json:"protocol"`
	Status   string `json:"status"`
	Code     string `json:"code,omitempty"`
	// Detail is the target engine's own bounded, masked explanation of a
	// refusal or failure. Display only: never persisted by a controller.
	Detail    string             `json:"detail,omitempty"`
	Target    string             `json:"target,omitempty"`
	Operation *Operation         `json:"operation,omitempty"`
	Service   *ServiceDiagnostic `json:"service,omitempty"`
	Logs      *LogDiagnostic     `json:"logs,omitempty"`
	File      *FileDiagnostic    `json:"file,omitempty"`
}

// FleetRefusal is a response carrying only a fixed status and code.
func FleetRefusal(status, code string) FleetResponse {
	return FleetResponse{Protocol: FleetProtocol, Status: status, Code: code}
}

// checkEnvelope validates the parts of a response every verb shares.
func (r FleetResponse) checkEnvelope() error {
	if r.Protocol != FleetProtocol {
		return fmt.Errorf("target answered outside the fleet protocol")
	}
	switch r.Status {
	case FleetOK:
		if r.Code != "" {
			return fmt.Errorf("target answered with an inconsistent status")
		}
	case FleetRefused, FleetFailed:
		if !fleetCodes[r.Code] {
			return fmt.Errorf("target answered with a code outside the fleet protocol")
		}
	default:
		return fmt.Errorf("target answered with a status outside the fleet protocol")
	}
	if r.Target != "" && !hexID(r.Target, 64) {
		return fmt.Errorf("target answered with an invalid identity")
	}
	return nil
}
