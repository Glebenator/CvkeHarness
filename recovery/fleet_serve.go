// Serves fleet-dispatch requests on target executors with authorization checks and status replies.

package recovery

import (
	"context"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

type FleetAuthorizer func(ctx context.Context, verb string, op Operation) error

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

func (e *Engine) fleetOperation(op Operation, err error) FleetResponse {
	r := FleetResponse{Protocol: FleetProtocol, Status: FleetOK}
	if err != nil {
		r = fleetFailure(FleetFailed, CodeOperationFailed, err)
	}
	if op.ID != "" {
		op.Manifest = nil
		r.Operation = &op
	}
	return r
}

func fleetFailure(status, code string, err error) FleetResponse {
	r := FleetRefusal(status, code)
	r.Detail = boundedNote(err.Error())
	return r
}

const maxRemoteNote = 256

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
