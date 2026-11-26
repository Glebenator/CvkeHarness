package recovery

import (
	"context"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

// FleetAuthorizer is the target's own gate for a prepare, apply or recover
// a controller requested: the dispatcher evaluates the target's policy
// (including remote.mutations) and records the decision in the target's
// audit log. verb is FleetPrepare, FleetApply or FleetRecover. For apply
// and recover op is the verified journaled operation; for prepare it is
// the unprepared request: only Target and each Plan.Entries' Action and
// Path are set, and Plan.Service names the requested instance. A
// *FleetAuthError refusal is answered with its code; any other error with
// CodeNotAuthorized. Nothing runs unless it returns nil.
type FleetAuthorizer func(ctx context.Context, verb string, op Operation) error

// ServeFleet runs one parsed protocol request against this executor's own
// engine and returns the single response to write. The controller's
// opinion is never trusted: identities, digests, plan kinds and every
// engine rule are checked here, under this executor's configuration and
// lock. payload is read only by verbs that take one.
func (e *Engine) ServeFleet(ctx context.Context, c FleetCommand, payload io.Reader, authorize FleetAuthorizer) FleetResponse {
	if c.validate() != nil {
		return FleetRefusal(FleetRefused, CodeBadCommand)
	}
	if c.Verb == FleetIdentity {
		return FleetResponse{Protocol: FleetProtocol, Status: FleetOK, Target: e.target}
	}
	if c.Target != e.target {
		return FleetRefusal(FleetRefused, CodeTargetMismatch)
	}
	switch c.Verb {
	case FleetPrepare:
		return e.servePrepare(ctx, payload, authorize)
	case FleetInspect, FleetApply, FleetRecover:
		return e.serveOperation(ctx, c, authorize)
	case FleetDiagService, FleetDiagLogs, FleetDiagFingerprint:
		return e.serveDiagnostic(ctx, c)
	}
	return FleetRefusal(FleetRefused, CodeBadCommand)
}

// servePrepare reads one plan (a Request without the SSH adapter) from
// payload, at most FleetMaxPayload bytes, and prepares it under this
// executor's own rules: roots, protected paths, budgets, service scopes
// and the NGINX grammar are all checked here.
func (e *Engine) servePrepare(ctx context.Context, payload io.Reader, authorize FleetAuthorizer) FleetResponse {
	if payload == nil {
		return FleetRefusal(FleetRefused, CodeBadPayload)
	}
	b, err := io.ReadAll(io.LimitReader(payload, FleetMaxPayload+1))
	if err != nil {
		return FleetRefusal(FleetRefused, CodeBadPayload)
	}
	if len(b) > FleetMaxPayload {
		return FleetRefusal(FleetRefused, CodePayloadTooLarge)
	}
	var req Request
	if DecodeStrict(b, &req) != nil {
		return FleetRefusal(FleetRefused, CodeBadPayload)
	}
	if req.SSHService != "" {
		return FleetRefusal(FleetRefused, CodeUnsupportedPlan)
	}
	if r, ok := authorized(ctx, authorize, FleetPrepare, requestedOperation(e.target, req)); !ok {
		return r
	}
	op, err := e.Prepare(ctx, req)
	if err != nil {
		r := fleetFailure(FleetRefused, CodePrepareRefused, err)
		if op.ID != "" {
			op.Manifest = nil
			r.Operation = &op
		}
		return r
	}
	return e.fleetOperation(op, nil)
}

func (e *Engine) serveOperation(ctx context.Context, c FleetCommand, authorize FleetAuthorizer) FleetResponse {
	op, err := e.Inspect(ctx, c.ID)
	if err != nil {
		return fleetFailure(FleetRefused, CodeNotFound, err)
	}
	if op.Digest != c.Digest {
		return FleetRefusal(FleetRefused, CodeDigestMismatch)
	}
	if op.Plan.SSH != nil || op.Plan.Snapshot != nil {
		return FleetRefusal(FleetRefused, CodeUnsupportedPlan)
	}
	if c.Verb == FleetInspect {
		return e.fleetOperation(op, nil)
	}
	if r, ok := authorized(ctx, authorize, c.Verb, op); !ok {
		return r
	}
	service := op.Plan.Service != nil
	switch {
	case c.Verb == FleetApply && service:
		op, err = e.ApplyService(ctx, c.ID, c.Digest)
	case c.Verb == FleetApply:
		op, err = e.Apply(ctx, c.ID, c.Digest)
	case service:
		op, err = e.RecoverService(ctx, c.ID, c.Digest)
	default:
		op, err = e.Recover(ctx, c.ID, c.Digest)
	}
	return e.fleetOperation(op, err)
}

// authorized asks authorize about verb on op and returns the refusal to
// answer when it does not allow it. Without an authorizer nothing runs.
func authorized(ctx context.Context, authorize FleetAuthorizer, verb string, op Operation) (FleetResponse, bool) {
	if authorize == nil {
		return FleetRefusal(FleetRefused, CodeNotAuthorized), false
	}
	err := authorize(ctx, verb, op)
	if err == nil {
		return FleetResponse{}, true
	}
	code := CodeNotAuthorized
	var ae *FleetAuthError
	if errors.As(err, &ae) && (ae.Code == CodePolicyDenied || ae.Code == CodeLocalApproval) {
		code = ae.Code
	}
	return fleetFailure(FleetRefused, code, err), false
}

// requestedOperation is the unprepared form of req the authorizer sees.
func requestedOperation(target string, req Request) Operation {
	var op Operation
	op.Target = target
	for _, ch := range req.Changes {
		op.Plan.Entries = append(op.Plan.Entries, Entry{Action: ch.Action, Path: ch.Path})
	}
	if req.Service != "" {
		op.Plan.Service = &ServicePlan{Config: NGINXService{Name: req.Service}}
	}
	return op
}

// fleetOperation answers with op, the durable state an engine call left,
// even when the call failed: an error is never proof nothing changed.
func (e *Engine) fleetOperation(op Operation, err error) FleetResponse {
	r := FleetResponse{Protocol: FleetProtocol, Status: FleetOK}
	if err != nil {
		r = fleetFailure(FleetFailed, CodeOperationFailed, err)
	}
	if op.ID != "" {
		// The manifest bytes duplicate Plan; the controller re-derives
		// and verifies the digest from Plan.
		op.Manifest = nil
		r.Operation = &op
	}
	return r
}

// fleetFailure carries the engine's explanation as bounded, masked,
// single-line display text.
func fleetFailure(status, code string, err error) FleetResponse {
	r := FleetRefusal(status, code)
	r.Detail = boundedNote(err.Error())
	return r
}

const maxRemoteNote = 256

// boundedNote masks text, strips terminal controls and cuts it to
// maxRemoteNote bytes on a rune boundary.
func boundedNote(text string) string {
	text = termui.SanitizeLine(secrets.Mask(text))
	if len(text) > maxRemoteNote {
		cut := maxRemoteNote
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut]
	}
	return text
}
