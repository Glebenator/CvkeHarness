// Defines and parses the fixed fleet-dispatch command grammar, response payloads, and error types.

package recovery

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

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

	FleetMaxCommand  = 1280
	FleetMaxPayload  = 8 << 20
	FleetMaxResponse = 16 << 20
	FleetMaxLogLines = 200
)

type FleetCommand struct {
	Verb   string
	Target string
	ID     string
	Digest string
	Unit   string
	Lines  int
	Path   string
}

var fleetArity = map[string]int{
	FleetIdentity: 0, FleetPrepare: 1, FleetInspect: 3, FleetApply: 3, FleetRecover: 3,
	FleetDiagService: 2, FleetDiagLogs: 3, FleetDiagFingerprint: 2,
}

var errFleetCommand = fmt.Errorf("not a fleet protocol command")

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

const (
	FleetOK      = "ok"
	FleetRefused = "refused"
	FleetFailed  = "failed"
)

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
	CodePolicyDenied    = "policy_denied"
	CodeLocalApproval   = "local_approval_required"
)

type FleetAuthError struct{ Code, Reason string }

func (e *FleetAuthError) Error() string { return e.Reason }

func fleetAuthHint(code string) string {
	switch code {
	case CodePolicyDenied:
		return "the target's own security policy denies this change"
	case CodeLocalApproval:
		return "the target's policy asks for approval and no operator is present there: set remote.mutations: allow in the target's security policy to delegate fleet changes to enrolled controllers, or have the target's operator confirm it locally with 'cvkeharness recovery apply|recover <id> --confirm <digest>'"
	}
	return ""
}

type FleetCodeError struct{ Status, Verb, Code string }

func (e *FleetCodeError) Error() string {
	msg := "target " + e.Status + " " + e.Verb + ": " + e.Code
	if hint := fleetAuthHint(e.Code); hint != "" {
		msg += " (" + hint + ")"
	}
	return msg
}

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

type FleetResponse struct {
	Protocol  string             `json:"protocol"`
	Status    string             `json:"status"`
	Code      string             `json:"code,omitempty"`
	Detail    string             `json:"detail,omitempty"`
	Target    string             `json:"target,omitempty"`
	Operation *Operation         `json:"operation,omitempty"`
	Service   *ServiceDiagnostic `json:"service,omitempty"`
	Logs      *LogDiagnostic     `json:"logs,omitempty"`
	File      *FileDiagnostic    `json:"file,omitempty"`
}

func FleetRefusal(status, code string) FleetResponse {
	return FleetResponse{Protocol: FleetProtocol, Status: status, Code: code}
}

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
