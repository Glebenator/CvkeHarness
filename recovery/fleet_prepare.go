package recovery

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
)

// FleetPrepareRequest is the reviewed plan for one host: the exact file
// changes (and optional operator-defined NGINX instance) its own executor
// prepares. Managed SSH and snapshots stay outside fleet coverage.
type FleetPrepareRequest struct {
	Host    string   `json:"host"`
	Changes []Change `json:"changes"`
	Service string   `json:"service,omitempty"`
}

// CheckFleetPrepare applies the controller-side structural checks of a
// remote prepare: bounded hosts and changes, literal clean paths, known
// actions, no duplicates, a payload within FleetMaxPayload. The target's
// own engine applies its roots, protected paths, budgets and service
// scopes; the controller's opinion of those is never what decides.
func CheckFleetPrepare(reqs []FleetPrepareRequest) error {
	if len(reqs) < 1 || len(reqs) > 32 {
		return fmt.Errorf("remote prepare takes 1..32 host plans")
	}
	hosts := map[string]bool{}
	for _, r := range reqs {
		if !plainName(r.Host) || hosts[r.Host] {
			return fmt.Errorf("each host plan needs a distinct enrolled host name")
		}
		hosts[r.Host] = true
		if len(r.Changes) < 1 || len(r.Changes) > 10000 || (r.Service != "" && !plainName(r.Service)) {
			return fmt.Errorf("host %s: a plan needs 1..10000 exact changes and at most one service name", r.Host)
		}
		paths := map[string]bool{}
		for _, ch := range r.Changes {
			if !filepath.IsAbs(ch.Path) || filepath.Clean(ch.Path) != ch.Path || paths[ch.Path] {
				return fmt.Errorf("host %s: paths must be distinct clean absolute paths", r.Host)
			}
			paths[ch.Path] = true
			if ch.Action != "replace" && ch.Action != "create" && ch.Action != "delete" {
				return fmt.Errorf("host %s: unsupported file action %q", r.Host, ch.Action)
			}
		}
		if b, err := fleetPayload(r); err != nil || len(b) > FleetMaxPayload {
			return fmt.Errorf("host %s: plan exceeds the %d-byte fleet payload limit", r.Host, FleetMaxPayload)
		}
	}
	return nil
}

func fleetPayload(r FleetPrepareRequest) ([]byte, error) {
	return json.Marshal(Request{Changes: r.Changes, Service: r.Service})
}

// matchesFleetRequest reports whether the manifest a target prepared is
// exactly the reviewed plan: the same entries in order with the same
// actions, the requested content (by SHA-256 and size), create modes,
// expected originals and service instance.
func matchesFleetRequest(m Manifest, r FleetPrepareRequest) bool {
	if len(m.Entries) != len(r.Changes) || m.SSH != nil || m.Snapshot != nil || (m.Service == nil) != (r.Service == "") || (m.Service != nil && m.Service.Config.Name != r.Service) {
		return false
	}
	for i, ch := range r.Changes {
		en := m.Entries[i]
		if en.Action != ch.Action || en.Path != ch.Path || (ch.ExpectedSHA256 != "" && en.Before.SHA256 != ch.ExpectedSHA256) {
			return false
		}
		if ch.Action == "delete" {
			if en.After.Exists {
				return false
			}
			continue
		}
		mode := ch.Mode
		if mode == 0 {
			mode = 0600
		}
		if !en.After.Exists || en.After.SHA256 != sum([]byte(ch.Content)) || en.After.Bytes != int64(len(ch.Content)) || (ch.Action == "create" && en.After.Mode != mode) {
			return false
		}
	}
	return true
}

// PrepareRemoteBatch prepares each reviewed host plan on its target over
// the pinned transport, then binds the results and the rollout gate into a
// batch exactly as PrepareBatch does. Each target validates its plan with its own engine
// rules and answers with the operation it journaled; a host is recorded
// as prepared only when that manifest's digest verifies and the manifest
// is exactly the reviewed plan, and PrepareBatch then re-reads it by exact
// id and digest. A target's refusal is a typed status (its bounded
// explanation is a display note); earlier hosts' prepared operations are
// left ready and unbound, and expire with their approval window.
func (e *Engine) PrepareRemoteBatch(ctx context.Context, reqs []FleetPrepareRequest, rollout FleetRollout) (FleetBatch, error) {
	b := FleetBatch{BatchRecord: BatchRecord{Target: e.target, Policy: e.policy}}
	if err := CheckFleetPrepare(reqs); err != nil {
		return b, err
	}
	if err := rollout.Validate(); err != nil {
		return b, err
	}
	if len(reqs) > e.fleet.Limits.MaxHosts {
		return b, fmt.Errorf("batch exceeds configured host limit")
	}
	var refs []FleetReference
	for _, r := range reqs {
		host, err := e.fleetHost(r.Host)
		if err != nil {
			return b, err
		}
		plan, err := captureFleetHost(host)
		if err != nil {
			return b, err
		}
		payload, err := fleetPayload(r)
		if err != nil {
			return b, err
		}
		resp, err := e.fleetRequest(ctx, plan, FleetCommand{Verb: FleetPrepare}, payload)
		if err != nil {
			return b, fmt.Errorf("host %s: %w", r.Host, err)
		}
		b.note(r.Host, Operation{}, resp.Detail)
		if resp.Status != FleetOK || resp.Operation == nil {
			if resp.Status == FleetOK {
				return b, fmt.Errorf("host %s answered prepare without an operation", r.Host)
			}
			return b, fmt.Errorf("host %s: %w", r.Host, &FleetCodeError{Status: resp.Status, Verb: FleetPrepare, Code: resp.Code})
		}
		op := *resp.Operation
		if err = validateFleetOperation(op, FleetReference{ID: op.ID, Digest: op.Digest}, host.ExpectedTarget); err != nil {
			return b, fmt.Errorf("host %s: %w", r.Host, err)
		}
		if op.Status != Ready || !matchesFleetRequest(op.Plan, r) {
			return b, fmt.Errorf("host %s: the prepared operation is not ready or is not exactly the reviewed plan", r.Host)
		}
		b.note(r.Host, op, "")
		refs = append(refs, FleetReference{Host: r.Host, ID: op.ID, Digest: op.Digest})
	}
	notes := b.Remote
	b, err := e.PrepareBatch(ctx, refs, rollout)
	b.Remote = append(notes, b.Remote...)
	return b, err
}
