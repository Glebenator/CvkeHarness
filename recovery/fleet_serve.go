package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

// FleetAuthorizer is the target's own gate for an apply or recover a
// controller requested: the dispatcher evaluates the target's policy and
// records the approval in the target's audit log, exactly as the local
// operator CLI does for "recovery apply --confirm <digest>". verb is
// FleetApply or FleetRecover; op is the verified journaled operation.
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
		return e.servePrepare(ctx, payload)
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
func (e *Engine) servePrepare(ctx context.Context, payload io.Reader) FleetResponse {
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
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF {
		return FleetRefusal(FleetRefused, CodeBadPayload)
	}
	if req.SSHService != "" {
		return FleetRefusal(FleetRefused, CodeUnsupportedPlan)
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
	if authorize == nil {
		return FleetRefusal(FleetRefused, CodeNotAuthorized)
	}
	if err = authorize(ctx, c.Verb, op); err != nil {
		return fleetFailure(FleetRefused, CodeNotAuthorized, err)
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
