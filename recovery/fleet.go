package recovery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"
)

// Fleet deliberately supports one pre-prepared file or NGINX operation per
// distinct target, serial dispatch, and explicit reverse-order recovery. SSH
// listener changes and snapshots have separate lifecycle/coverage and are not
// silently coerced into this workflow.
type FleetLimits struct {
	MaxHosts          int   `json:"max_hosts" yaml:"max_hosts"`
	MaxFiles          int   `json:"max_files" yaml:"max_files"`
	MaxBytes          int64 `json:"max_bytes" yaml:"max_bytes"`
	MaxServices       int   `json:"max_services" yaml:"max_services"`
	MaxRepairAttempts int   `json:"max_repair_attempts" yaml:"max_repair_attempts"`
	MaxAgeSeconds     int64 `json:"max_age_seconds" yaml:"max_age_seconds"`
}

func DefaultFleetLimits() FleetLimits { return FleetLimits{4, 100, 32 << 20, 2, 2, 900} }
func (l FleetLimits) validate() error {
	if l.MaxHosts < 1 || l.MaxHosts > 32 || l.MaxFiles < 1 || l.MaxFiles > 10000 || l.MaxBytes < 1 || l.MaxBytes > 1<<30 || l.MaxServices < 0 || l.MaxServices > 32 || l.MaxRepairAttempts < 1 || l.MaxRepairAttempts > 3 || l.MaxAgeSeconds < 1 || l.MaxAgeSeconds > 86400 {
		return fmt.Errorf("invalid fleet limits (maximum 32 hosts, 10000 files, 1 GiB, 3 repairs per target, 24 hours)")
	}
	return nil
}

type FleetHost struct {
	Name           string `json:"name" yaml:"name"`
	Address        string `json:"address" yaml:"address"`
	Port           int    `json:"port" yaml:"port"`
	User           string `json:"user" yaml:"user"`
	ExpectedTarget string `json:"expected_target" yaml:"expected_target"`
	SSHBinary      string `json:"ssh_binary" yaml:"ssh_binary"`
	IdentityFile   string `json:"identity_file" yaml:"identity_file"`
	KnownHostsFile string `json:"known_hosts_file" yaml:"known_hosts_file"`
	TimeoutSeconds int    `json:"timeout_seconds" yaml:"timeout_seconds"`
}
type FleetConfig struct {
	Hosts  []FleetHost `json:"hosts" yaml:"hosts"`
	Limits FleetLimits `json:"limits" yaml:"limits"`
}

func hexID(s string, n int) bool { return len(s) == n && strings.Trim(s, "0123456789abcdef") == "" }
func plainName(s string) bool {
	return len(s) > 0 && len(s) <= 64 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == "" && s[0] != '-'
}
func fleetPath(s string) bool {
	return filepath.IsAbs(s) && filepath.Clean(s) == s && len(s) <= 1024 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-") == ""
}

// validate checks f and that every fleet credential lives inside the
// protected state directory base.
func (f FleetConfig) validate(base string) error {
	if err := f.validateStatic(); err != nil {
		return err
	}
	for _, h := range f.Hosts {
		// The controller's recovery root protection also protects these credentials
		// from typed file, service and snapshot workflows.
		if !within(h.IdentityFile, base) || !within(h.KnownHostsFile, base) {
			return fmt.Errorf("fleet identity and host-key files must be inside the protected state directory")
		}
	}
	return nil
}

// validateStatic checks f without reference to the state directory. Zero
// limits select DefaultFleetLimits.
func (f FleetConfig) validateStatic() error {
	if f.Limits == (FleetLimits{}) {
		f.Limits = DefaultFleetLimits()
	}
	if err := f.Limits.validate(); err != nil {
		return err
	}
	if len(f.Hosts) > 32 {
		return fmt.Errorf("at most 32 fleet hosts may be configured")
	}
	names, targets := map[string]bool{}, map[string]bool{}
	for _, h := range f.Hosts {
		if !plainName(h.Name) || !plainName(h.User) || net.ParseIP(h.Address) == nil || h.Port < 1 || h.Port > 65535 || !hexID(h.ExpectedTarget, 64) || h.TimeoutSeconds < 1 || h.TimeoutSeconds > 120 || names[h.Name] || targets[h.ExpectedTarget] {
			return fmt.Errorf("invalid or duplicate fleet host; literal IP and unique expected executor identity required")
		}
		names[h.Name], targets[h.ExpectedTarget] = true, true
		for _, p := range []string{h.SSHBinary, h.IdentityFile, h.KnownHostsFile} {
			if !fleetPath(p) {
				return fmt.Errorf("fleet paths must be clean absolute paths with simple literal characters")
			}
		}
		if h.IdentityFile == h.KnownHostsFile {
			return fmt.Errorf("fleet identity and host-key files must be distinct")
		}
	}
	return nil
}
func (e *Engine) FleetHosts() []FleetHost { return append([]FleetHost(nil), e.fleet.Hosts...) }

type FleetHostPlan struct {
	Config     FleetHost   `json:"config"`
	SSHBinary  Fingerprint `json:"ssh_binary"`
	Identity   Fingerprint `json:"identity"`
	KnownHosts Fingerprint `json:"known_hosts"`
}
type FleetReference struct {
	Host   string `json:"host"`
	ID     string `json:"id"`
	Digest string `json:"digest"`
}
type FleetEntry struct {
	Host      FleetHostPlan `json:"host"`
	Operation Operation     `json:"operation"`
}
type FleetImpact struct {
	Hosts    int   `json:"hosts"`
	Files    int   `json:"files"`
	Bytes    int64 `json:"bytes"` // original plus candidate logical bytes; no deletion credit
	Services int   `json:"services"`
}
type FleetPlan struct {
	Version   int          `json:"version"`
	CreatedAt time.Time    `json:"created_at"`
	Limits    FleetLimits  `json:"limits"`
	Impact    FleetImpact  `json:"impact"`
	Rollout   FleetRollout `json:"rollout"`
	Entries   []FleetEntry `json:"entries"`
}
type FleetOutcome struct {
	Dispatched       bool   `json:"dispatched"`
	State            string `json:"state"`
	Repairs          int    `json:"repairs"`
	ObservedRevision int64  `json:"observed_revision,omitempty"`
	// Health is the inter-host gate's result for this host (HealthPassed,
	// HealthFailed, HealthUncertain), empty when no gate ran.
	Health string `json:"health,omitempty"`
	// Rollout is this host's derived position (RolloutApplied, ...).
	Rollout string `json:"rollout,omitempty"`
}
type FleetBatch struct {
	BatchRecord
	Plan     FleetPlan      `json:"plan"`
	Outcomes []FleetOutcome `json:"outcomes"`
	// Summary states which hosts are applied, where the rollout halted
	// and which hosts were never dispatched (derived, not persisted).
	Summary string `json:"rollout_summary,omitempty"`
	// Remote holds what target executors said in their free-form problem
	// field during this call, for display only: bounded, masked and
	// stripped of terminal controls. It is remote-derived (untrusted) text,
	// never persisted and never part of the reviewed plan.
	Remote []FleetRemoteNote `json:"remote_diagnostics,omitempty"`
}

// FleetRemoteNote is one target executor's diagnostic for display.
type FleetRemoteNote struct {
	Host      string `json:"host"`
	Operation string `json:"operation"`
	Status    string `json:"status"`
	Problem   string `json:"problem"`
}

// note keeps a bounded, sanitised display copy of what a target said in
// free form: op's problem field and the response detail. The status shown
// is the protocol-validated one.
func (b *FleetBatch) note(host string, op Operation, detail string) {
	for _, text := range []string{op.Problem, detail} {
		if text == "" || len(b.Remote) >= 64 {
			continue
		}
		status := op.Status
		if !KnownStatus(status) {
			status = ""
		}
		b.Remote = append(b.Remote, FleetRemoteNote{Host: host, Operation: op.ID, Status: status, Problem: boundedNote(text)})
	}
}

const FleetStopped = "rollout_stopped"

func batchDigest(target, policy string, p FleetPlan) string {
	b, _ := json.Marshal(struct {
		Target, Policy string
		Plan           FleetPlan
	}{target, policy, p})
	return sum(b)
}

// saveBatch journals status/problem and the current outcomes of b. The
// plan is encoded and written once, with the first record. On failure the
// outcomes revert to the last durable evidence, so a caller never reports
// progress that was not persisted.
func (e *Engine) saveBatch(ctx context.Context, b *FleetBatch, status, problem string, claims []BatchClaim) error {
	if b.Revision == 0 {
		var err error
		if b.Manifest, err = json.Marshal(b.Plan); err != nil {
			return err
		}
	}
	progress, err := encodeOutcomes(b.Outcomes)
	if err == nil {
		err = e.journal.saveBatch(ctx, &b.BatchRecord, status, problem, progress, claims)
	}
	if err != nil && b.Revision != 0 {
		if durable, derr := decodeOutcomes(b.Progress); derr == nil {
			b.Outcomes = durable
		}
	}
	b.annotate()
	return err
}

// encodeOutcomes is the journaled form of the per-entry evidence: one
// [dispatched, status code, repairs, observed revision, health code]
// integer tuple per entry, which secret masking cannot alter.
func encodeOutcomes(outcomes []FleetOutcome) (json.RawMessage, error) {
	rows := make([][5]int64, len(outcomes))
	for i, o := range outcomes {
		code, err := statusCode(o.State)
		if err != nil {
			return nil, err
		}
		health, ok := healthCodes[o.Health]
		if !ok {
			return nil, fmt.Errorf("invalid health gate result %q", o.Health)
		}
		if o.Dispatched {
			rows[i][0] = 1
		}
		rows[i][1], rows[i][2], rows[i][3], rows[i][4] = code, int64(o.Repairs), o.ObservedRevision, health
	}
	return json.Marshal(rows)
}

func decodeOutcomes(raw json.RawMessage) ([]FleetOutcome, error) {
	var rows [][5]int64
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("invalid batch progress: %w", err)
	}
	healthNames := map[int64]string{}
	for name, code := range healthCodes {
		healthNames[code] = name
	}
	out := make([]FleetOutcome, len(rows))
	for i, r := range rows {
		state, ok := statusNames[r[1]]
		health, hok := healthNames[r[4]]
		if (r[0] != 0 && r[0] != 1) || !ok || !hok || r[2] < 0 || r[2] > 3 || r[3] < 0 {
			return nil, fmt.Errorf("invalid batch progress")
		}
		out[i] = FleetOutcome{Dispatched: r[0] == 1, State: state, Repairs: int(r[2]), ObservedRevision: r[3], Health: health}
	}
	return out, nil
}

func (e *Engine) InspectBatch(ctx context.Context, id string) (FleetBatch, error) {
	r, err := e.journal.getBatch(ctx, id)
	if err != nil {
		return FleetBatch{}, err
	}
	b := FleetBatch{BatchRecord: r}
	if err = json.Unmarshal(r.Manifest, &b.Plan); err != nil {
		return b, err
	}
	if b.Outcomes, err = decodeOutcomes(r.Progress); err != nil {
		return b, err
	}
	if !hexID(id, 32) || b.Target != e.target || b.Plan.Version != 1 || batchDigest(b.Target, b.Policy, b.Plan) != b.Digest || len(b.Outcomes) != len(b.Plan.Entries) || len(b.Outcomes) < 1 || len(b.Outcomes) > 32 {
		return b, fmt.Errorf("invalid, altered or foreign-controller batch")
	}
	for _, o := range b.Outcomes {
		if o.Repairs < 0 || o.Repairs > b.Plan.Limits.MaxRepairAttempts {
			return b, fmt.Errorf("invalid repair evidence")
		}
	}
	if err = b.Plan.Rollout.Validate(); err != nil {
		return b, fmt.Errorf("invalid batch rollout: %w", err)
	}
	b.annotate()
	return b, nil
}
func (e *Engine) ListBatches(ctx context.Context) ([]BatchRecord, error) {
	return e.journal.listBatches(ctx)
}

// fleetRequest sends c to h's executor (bound to h's expected identity) and
// validates the response envelope. A refusal or failure is returned as a
// response; the error is for transport and protocol failures only.
func (e *Engine) fleetRequest(ctx context.Context, h FleetHostPlan, c FleetCommand, payload []byte) (FleetResponse, error) {
	if c.Verb != FleetIdentity {
		c.Target = h.Config.ExpectedTarget
	}
	if c.validate() != nil {
		return FleetResponse{}, fmt.Errorf("invalid remote fleet request")
	}
	var r FleetResponse
	var err error
	if e.fleetCall != nil {
		r, err = e.fleetCall(ctx, h, c, payload)
	} else {
		r, err = callFleetSSH(ctx, e.assets, h, c, payload)
	}
	if err == nil {
		err = r.checkEnvelope()
	}
	return r, err
}

// callFleet runs an operation verb on h. It returns the operation the
// target reported (possibly alongside a failure: an error is never proof
// nothing changed) and the target's free-form detail for display. The
// error text carries only typed codes, never remote text.
func (e *Engine) callFleet(ctx context.Context, h FleetHostPlan, verb, id, digest string) (Operation, string, error) {
	r, err := e.fleetRequest(ctx, h, FleetCommand{Verb: verb, ID: id, Digest: digest}, nil)
	if err != nil {
		return Operation{}, "", err
	}
	if r.Operation == nil {
		if r.Status == FleetOK {
			return Operation{}, r.Detail, fmt.Errorf("target answered %s without an operation", verb)
		}
		return Operation{}, r.Detail, &FleetCodeError{Status: r.Status, Verb: verb, Code: r.Code}
	}
	return *r.Operation, r.Detail, nil
}
func validateFleetOperation(op Operation, ref FleetReference, target string) error {
	if !hexID(ref.ID, 32) || !hexID(ref.Digest, 64) || op.ID != ref.ID || op.Digest != ref.Digest || op.Target != target || op.Plan.Version != 1 || planDigest(op.Target, op.Policy, op.Plan) != op.Digest {
		return fmt.Errorf("remote operation identity or digest mismatch")
	}
	if op.Plan.SSH != nil || op.Plan.Snapshot != nil || len(op.Plan.Entries) < 1 || len(op.Plan.Entries) > 10000 {
		return fmt.Errorf("fleet supports bounded regular-file and NGINX plans only")
	}
	// The status is outside the verified digest: accept only the protocol's
	// closed set.
	if !KnownStatus(op.Status) || op.Revision < 1 {
		return fmt.Errorf("remote executor reported a status or revision outside the recovery protocol")
	}
	return nil
}
func measureFleet(entries []FleetEntry) (FleetImpact, error) {
	impact := FleetImpact{Hosts: len(entries)}
	seen := map[string]bool{}
	for _, en := range entries {
		if seen[en.Operation.Target] {
			return impact, fmt.Errorf("a batch may affect each machine/principal only once")
		}
		seen[en.Operation.Target] = true
		impact.Files += len(en.Operation.Plan.Entries)
		if en.Operation.Plan.Service != nil {
			impact.Services++
		}
		for _, file := range en.Operation.Plan.Entries {
			for _, n := range []int64{file.Before.Bytes, file.After.Bytes} {
				if n < 0 || n > 1<<30 || impact.Bytes > 1<<30-n {
					return impact, fmt.Errorf("aggregate byte impact exceeds 1 GiB")
				}
				impact.Bytes += n
			}
		}
	}
	return impact, nil
}
func (i FleetImpact) within(l FleetLimits) bool {
	return i.Hosts <= l.MaxHosts && i.Files <= l.MaxFiles && i.Bytes <= l.MaxBytes && i.Services <= l.MaxServices
}

// PrepareBatch binds exact prepared target operations, the aggregate
// impact and the reviewed rollout gate into one batch.
func (e *Engine) PrepareBatch(ctx context.Context, refs []FleetReference, rollout FleetRollout) (FleetBatch, error) {
	if err := rollout.Validate(); err != nil {
		return FleetBatch{}, err
	}
	unlock, err := e.locked()
	if err != nil {
		return FleetBatch{}, err
	}
	defer unlock()
	if err = e.fresh(); err != nil {
		return FleetBatch{}, err
	}
	if err = e.noArmedSSH(ctx); err != nil {
		return FleetBatch{}, err
	}
	if len(refs) < 1 || len(refs) > e.fleet.Limits.MaxHosts {
		return FleetBatch{}, fmt.Errorf("batch exceeds configured host limit")
	}
	b := FleetBatch{BatchRecord: BatchRecord{Target: e.target, Policy: e.policy}, Plan: FleetPlan{Version: 1, CreatedAt: time.Now().UTC(), Limits: e.fleet.Limits, Rollout: rollout}}
	var claims []BatchClaim
	for _, ref := range refs {
		host, err := e.fleetHost(ref.Host)
		if err != nil {
			return b, err
		}
		h, err := captureFleetHost(host)
		if err != nil {
			return b, err
		}
		op, detail, err := e.callFleet(ctx, h, FleetInspect, ref.ID, ref.Digest)
		b.note(host.Name, Operation{}, detail)
		if err != nil {
			return b, err
		}
		if err = validateFleetOperation(op, ref, host.ExpectedTarget); err != nil {
			return b, err
		}
		b.note(host.Name, op, "")
		if op.Status != Ready {
			return b, fmt.Errorf("remote operation must be ready")
		}
		// Avoid retaining duplicate encoded manifests and volatile measurement
		// history, and never persist remote free-form text in the plan.
		op.Manifest = nil
		op.Checks = nil
		op.Problem = ""
		b.Plan.Entries = append(b.Plan.Entries, FleetEntry{h, op})
		b.Outcomes = append(b.Outcomes, FleetOutcome{State: Ready})
		claims = append(claims, BatchClaim{Target: op.Target, OperationID: op.ID})
	}
	b.Plan.Impact, err = measureFleet(b.Plan.Entries)
	if err != nil {
		return b, err
	}
	if !b.Plan.Impact.within(e.fleet.Limits) {
		return b, fmt.Errorf("aggregate file, byte or service impact exceeds operator limits")
	}
	if rollout.Gated() {
		if err = checkSoakSchedule(rollout, b.Plan.Entries, time.Now()); err != nil {
			return b, err
		}
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return b, err
	}
	b.ID = hex.EncodeToString(random[:])
	b.Digest = batchDigest(b.Target, b.Policy, b.Plan)
	err = e.saveBatch(ctx, &b, Ready, "", claims)
	return b, err
}
func (e *Engine) currentFleetPlan(b FleetBatch) error {
	if b.Policy != e.policy {
		return fmt.Errorf("controller policy changed; application refused")
	}
	if !b.Plan.Impact.within(e.fleet.Limits) {
		return fmt.Errorf("batch exceeds current operator impact limits")
	}
	if time.Since(b.Plan.CreatedAt) > time.Duration(min(b.Plan.Limits.MaxAgeSeconds, e.fleet.Limits.MaxAgeSeconds))*time.Second || b.Plan.CreatedAt.After(time.Now().Add(time.Second)) {
		return fmt.Errorf("batch approval manifest expired")
	}
	for _, entry := range b.Plan.Entries {
		found := false
		for _, h := range e.fleet.Hosts {
			if h == entry.Host.Config {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("fleet transport configuration changed; application refused")
		}
	}
	return nil
}

// inspectFleetEntry reads and validates en's operation on its target,
// noting the target's free-form text on b for display.
func (e *Engine) inspectFleetEntry(ctx context.Context, b *FleetBatch, en FleetEntry) (Operation, error) {
	op, detail, err := e.callFleet(ctx, en.Host, FleetInspect, en.Operation.ID, en.Operation.Digest)
	if err == nil {
		err = validateFleetOperation(op, FleetReference{ID: en.Operation.ID, Digest: en.Operation.Digest}, en.Operation.Target)
	}
	if err == nil {
		b.note(en.Host.Config.Name, op, detail)
	} else {
		b.note(en.Host.Config.Name, Operation{}, detail)
	}
	return op, err
}
func (e *Engine) ApplyBatch(ctx context.Context, id, digest string) (FleetBatch, error) {
	unlock, err := e.locked()
	if err != nil {
		return FleetBatch{}, err
	}
	defer unlock()
	if err = e.fresh(); err != nil {
		return FleetBatch{}, err
	}
	b, err := e.InspectBatch(ctx, id)
	if err != nil {
		return b, err
	}
	if digest != b.Digest {
		return b, fmt.Errorf("exact batch digest required")
	}
	if b.Status != Ready {
		return b, fmt.Errorf("a dispatched batch cannot be applied again; inspect/reconcile/recover")
	}
	if err = e.noArmedSSH(ctx); err != nil {
		return b, err
	}
	if err = e.currentFleetPlan(b); err != nil {
		return b, err
	}
	// Inspect every target before the first dispatch, then re-inspect each one
	// immediately before its dispatch. The target executor enforces live file,
	// service, policy, age and capacity preconditions under its own local lock.
	for _, en := range b.Plan.Entries {
		op, err := e.inspectFleetEntry(ctx, &b, en)
		if err != nil {
			return b, err
		}
		if op.Status != Ready {
			return b, fmt.Errorf("a target operation is no longer ready")
		}
	}
	for i, en := range b.Plan.Entries {
		if err = ctx.Err(); err == nil {
			var op Operation
			op, err = e.inspectFleetEntry(ctx, &b, en)
			if err == nil && op.Status != Ready {
				err = fmt.Errorf("target is no longer ready")
			}
		}
		if err != nil {
			return b, errors.Join(err, e.saveBatch(context.WithoutCancel(ctx), &b, FleetStopped, "pre-dispatch inspection failed; rollout stopped", nil))
		}
		b.Outcomes[i].Dispatched = true
		b.Outcomes[i].State = Unknown
		if err = e.saveBatch(ctx, &b, Applying, "", nil); err != nil {
			return b, err
		}
		if err = e.checkpoint("fleet_dispatched", i); err != nil {
			return b, err
		}
		op, detail, callErr := e.callFleet(ctx, en.Host, FleetApply, en.Operation.ID, en.Operation.Digest)
		if err = e.checkpoint("fleet_responded", i); err != nil {
			return b, err
		}
		if callErr == nil {
			callErr = validateFleetOperation(op, FleetReference{ID: en.Operation.ID, Digest: en.Operation.Digest}, en.Operation.Target)
		}
		if callErr == nil {
			b.note(en.Host.Config.Name, op, detail)
		} else {
			b.note(en.Host.Config.Name, Operation{}, detail)
		}
		if authRefusal(callErr) {
			// The target's own policy refused before its executor ran
			// anything: this host was never dispatched.
			b.Outcomes[i].Dispatched, b.Outcomes[i].State = false, Ready
			return b, errors.Join(fmt.Errorf("host %s: %w", en.Host.Config.Name, callErr), e.saveBatch(context.WithoutCancel(ctx), &b, FleetStopped, "the target's policy refused the dispatch before anything ran; rollout stopped; later hosts untouched", nil))
		}
		if callErr != nil {
			return b, errors.Join(callErr, e.saveBatch(context.WithoutCancel(ctx), &b, Unknown, "dispatched target outcome is unknown; rollout stopped; inspect before recovery", nil))
		}
		b.Outcomes[i].State, b.Outcomes[i].ObservedRevision = op.Status, op.Revision
		if op.Status != Committed {
			return b, errors.Join(fmt.Errorf("target did not commit"), e.saveBatch(context.WithoutCancel(ctx), &b, FleetStopped, "target did not commit; later hosts untouched", nil))
		}
		if err = e.saveBatch(ctx, &b, Applying, "", nil); err != nil {
			return b, err
		}
		if err = e.checkpoint("fleet_recorded", i); err != nil {
			return b, err
		}
		// The inter-host gate: the next host is dispatched only after this
		// one soaked and answered healthy.
		if i == len(b.Plan.Entries)-1 || !b.Plan.Rollout.Gated() {
			continue
		}
		b.Outcomes[i].Health = e.healthGate(ctx, b.Plan.Rollout, en)
		if b.Outcomes[i].Health != HealthPassed {
			return b, errors.Join(fmt.Errorf("health gate after %s %s; later hosts were not dispatched", en.Host.Config.Name, b.Outcomes[i].Health), e.saveBatch(context.WithoutCancel(ctx), &b, FleetStopped, "inter-host health gate failed or was uncertain; later hosts not dispatched", nil))
		}
		if err = e.saveBatch(ctx, &b, Applying, "", nil); err != nil {
			return b, err
		}
	}
	err = e.saveBatch(ctx, &b, Committed, "", nil)
	return b, err
}

// ReconcileBatch only inspects. It never retries apply and never resumes a
// stopped rollout. A fresh target CLI read cannot prove an in-flight command
// will never finish, so Ready after dispatch is still an unknown outcome.
func (e *Engine) ReconcileBatch(ctx context.Context, id string) (FleetBatch, error) {
	unlock, err := e.locked()
	if err != nil {
		return FleetBatch{}, err
	}
	defer unlock()
	b, err := e.InspectBatch(ctx, id)
	if err != nil {
		return b, err
	}
	if b.Status == Ready {
		return b, nil
	}
	allCommitted, allRecovered, dispatched := true, true, 0
	var problems []error
	for i, en := range b.Plan.Entries {
		if !b.Outcomes[i].Dispatched {
			allCommitted = false
			continue
		}
		dispatched++
		op, err := e.inspectFleetEntry(ctx, &b, en)
		if err != nil {
			problems = append(problems, err)
			b.Outcomes[i].State = Unknown
		} else {
			b.Outcomes[i].State, b.Outcomes[i].ObservedRevision = op.Status, op.Revision
			if op.Status == Ready {
				b.Outcomes[i].State = Unknown
			}
		}
		allCommitted = allCommitted && b.Outcomes[i].State == Committed
		allRecovered = allRecovered && b.Outcomes[i].State == Recovered
	}
	status, problem := FleetStopped, "inspected partial rollout; apply will not resume; explicit recovery remains available"
	if dispatched == 0 {
		problem = "rollout stopped before any host was dispatched; nothing was applied or restored"
	}
	if pending := undispatchedHosts(b); len(pending) > 0 {
		problem += "; operations still prepared (never dispatched): " + strings.Join(pending, ", ")
	}
	// Recovered needs evidence: at least one dispatched host, and every
	// dispatched host verified restored.
	switch {
	case allCommitted:
		status, problem = Committed, ""
	case allRecovered && dispatched > 0:
		status, problem = Recovered, ""
	}
	if len(problems) > 0 {
		status, problem = Unknown, "one or more target outcomes could not be inspected"
	}
	err = e.saveBatch(ctx, &b, status, problem, nil)
	return b, errors.Join(append(problems, err)...)
}

// undispatchedHosts names the hosts whose prepared operations the batch
// never dispatched.
func undispatchedHosts(b FleetBatch) []string {
	var out []string
	for i, en := range b.Plan.Entries {
		if i < len(b.Outcomes) && !b.Outcomes[i].Dispatched {
			out = append(out, en.Host.Config.Name)
		}
	}
	return out
}

func (e *Engine) RecoverBatch(ctx context.Context, id, digest string) (FleetBatch, error) {
	unlock, err := e.locked()
	if err != nil {
		return FleetBatch{}, err
	}
	defer unlock()
	b, err := e.InspectBatch(ctx, id)
	if err != nil {
		return b, err
	}
	if digest != b.Digest {
		return b, fmt.Errorf("exact batch digest required")
	}
	if b.Status == Ready {
		return b, fmt.Errorf("batch has not dispatched; nothing to restore")
	}
	if b.Status == Recovered {
		return b, nil
	}
	if len(undispatchedHosts(b)) == len(b.Plan.Entries) {
		return b, fmt.Errorf("no host of this batch was dispatched; nothing to restore (operations still prepared: %s)", strings.Join(undispatchedHosts(b), ", "))
	}
	if err = e.noArmedSSH(ctx); err != nil {
		return b, err
	}
	// Recovery keeps the saved transport/identity and does not require model
	// configuration or a fresh application TTL. Current limits can only lower
	// the persisted repair ceiling. Read-only inspection never consumes repairs.
	for i := len(b.Plan.Entries) - 1; i >= 0; i-- {
		if !b.Outcomes[i].Dispatched {
			continue
		}
		en := b.Plan.Entries[i]
		op, err := e.inspectFleetEntry(ctx, &b, en)
		if err != nil {
			return b, errors.Join(err, e.saveBatch(context.WithoutCancel(ctx), &b, Unknown, "recovery inspection unavailable; no retry was dispatched", nil))
		}
		if op.Status == Recovered {
			b.Outcomes[i].State = Recovered
			b.Outcomes[i].ObservedRevision = op.Revision
			continue
		}
		if b.Outcomes[i].Repairs >= min(b.Plan.Limits.MaxRepairAttempts, e.fleet.Limits.MaxRepairAttempts) {
			return b, errors.Join(fmt.Errorf("target repair-attempt limit reached; use the target-side operator recovery CLI after inspection"), e.saveBatch(ctx, &b, RecoveryFailed, "repair budget exhausted; automatic/controller repair stopped", nil))
		}
		b.Outcomes[i].Repairs++
		b.Outcomes[i].State = Unknown
		if err = e.saveBatch(ctx, &b, RollingBack, "", nil); err != nil {
			return b, err
		}
		if err = e.checkpoint("fleet_repair_dispatched", i); err != nil {
			return b, err
		}
		inspected := op
		op, detail, err := e.callFleet(ctx, en.Host, FleetRecover, en.Operation.ID, en.Operation.Digest)
		if faultErr := e.checkpoint("fleet_repair_responded", i); faultErr != nil {
			return b, faultErr
		}
		if authRefusal(err) {
			// Refused before anything ran: no repair was attempted.
			b.note(en.Host.Config.Name, Operation{}, detail)
			b.Outcomes[i].Repairs--
			b.Outcomes[i].State, b.Outcomes[i].ObservedRevision = inspected.Status, inspected.Revision
			return b, errors.Join(fmt.Errorf("host %s: %w", en.Host.Config.Name, err), e.saveBatch(context.WithoutCancel(ctx), &b, RecoveryFailed, "the target's policy refused restoration before anything ran; use the target-side recovery CLI or delegate with remote.mutations: allow", nil))
		}
		if err == nil {
			err = validateFleetOperation(op, FleetReference{ID: en.Operation.ID, Digest: en.Operation.Digest}, en.Operation.Target)
		}
		if err != nil {
			b.note(en.Host.Config.Name, Operation{}, detail)
			return b, errors.Join(err, e.saveBatch(context.WithoutCancel(ctx), &b, Unknown, "repair outcome unknown; inspect before another bounded attempt", nil))
		}
		b.note(en.Host.Config.Name, op, detail)
		b.Outcomes[i].State, b.Outcomes[i].ObservedRevision = op.Status, op.Revision
		if op.Status != Recovered {
			return b, errors.Join(fmt.Errorf("target recovery did not verify"), e.saveBatch(ctx, &b, RecoveryFailed, "target recovery did not verify; remaining repairs stopped", nil))
		}
		if err = e.saveBatch(ctx, &b, RollingBack, "", nil); err != nil {
			return b, err
		}
	}
	err = e.saveBatch(ctx, &b, Recovered, "", nil)
	return b, err
}
