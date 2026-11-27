// Validates fleet rollout soak schedules, calculates apply budgets, and runs health gates.

package recovery

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type FleetRollout struct {
	SoakSeconds int    `json:"soak_seconds,omitempty"`
	HealthUnit  string `json:"health_unit,omitempty"`
	HealthFiles bool   `json:"health_files,omitempty"`
}

const FleetMaxSoakSeconds = 1800

func (r FleetRollout) Gated() bool { return r.HealthUnit != "" || r.HealthFiles }

func (r FleetRollout) Validate() error {
	if r.SoakSeconds < 0 || r.SoakSeconds > FleetMaxSoakSeconds {
		return fmt.Errorf("soak_seconds must be 0..%d", FleetMaxSoakSeconds)
	}
	if r.HealthUnit != "" && !fleetUnit(r.HealthUnit) {
		return fmt.Errorf("health_unit must be a systemd unit name")
	}
	if r.SoakSeconds > 0 && !r.Gated() {
		return fmt.Errorf("a soak needs a health probe (health_unit and/or health_files)")
	}
	return nil
}

func (r FleetRollout) Describe(hosts int) string {
	if !r.Gated() {
		return fmt.Sprintf("apply to %d host(s) serially; no soak or health check between hosts; halts on first failure", hosts)
	}
	var probe []string
	if r.HealthUnit != "" {
		probe = append(probe, r.HealthUnit+" active")
	}
	if r.HealthFiles {
		probe = append(probe, "changed files match their reviewed fingerprints")
	}
	return fmt.Sprintf("apply to %d host(s) serially; %d s soak and health check between hosts (%s); halts on first failure", hosts, r.SoakSeconds, strings.Join(probe, ", "))
}

func (r FleetRollout) ApplyBudget(hosts []FleetHost) time.Duration {
	var d time.Duration
	for i, h := range hosts {
		d += time.Duration(h.TimeoutSeconds) * time.Second
		if i > 0 && r.Gated() {
			d += time.Duration(r.SoakSeconds) * time.Second
		}
	}
	return d
}

const (
	HealthPassed    = "passed"
	HealthFailed    = "failed"
	HealthUncertain = "uncertain"
)

var healthCodes = map[string]int64{"": 0, HealthPassed: 1, HealthFailed: 2, HealthUncertain: 3}

const (
	RolloutNotStarted = "not_started"
	RolloutApplied    = "applied"
	RolloutHaltedAt   = "halted_at"
	RolloutDispatched = "dispatched"
	RolloutRecovered  = "recovered"
)

func (b *FleetBatch) annotate() {
	last := -1
	for i, o := range b.Outcomes {
		if o.Dispatched {
			last = i
		}
	}
	stopped := b.Status == FleetStopped || b.Status == Unknown
	groups := map[string][]string{}
	var history []string
	for i := range b.Outcomes {
		o := &b.Outcomes[i]
		switch {
		case !o.Dispatched:
			o.Rollout = RolloutNotStarted
		case o.State == Recovered:
			o.Rollout = RolloutRecovered
		case o.Health == HealthFailed || o.Health == HealthUncertain, stopped && i == last && o.State != Committed:
			o.Rollout = RolloutHaltedAt
		case o.State == Committed:
			o.Rollout = RolloutApplied
		default:
			o.Rollout = RolloutDispatched
		}
		if i < len(b.Plan.Entries) {
			name := b.Plan.Entries[i].Host.Config.Name
			if o.Rollout == RolloutHaltedAt && o.Health != "" {
				name += " (health " + o.Health + ")"
			} else if o.Rollout == RolloutHaltedAt {
				name += " (" + o.State + ")"
			}
			groups[o.Rollout] = append(groups[o.Rollout], name)
			if o.Rollout != RolloutHaltedAt && (o.Health == HealthFailed || o.Health == HealthUncertain) {
				history = append(history, b.Plan.Entries[i].Host.Config.Name+" "+o.Health)
			}
		}
	}
	var parts []string
	for _, k := range []string{RolloutApplied, RolloutHaltedAt, RolloutDispatched, RolloutRecovered, RolloutNotStarted} {
		if len(groups[k]) > 0 {
			parts = append(parts, strings.ReplaceAll(k, "_", " ")+": "+strings.Join(groups[k], ", "))
		}
	}
	if len(history) > 0 {
		parts = append(parts, "health gate history: "+strings.Join(history, ", "))
	}
	b.Summary = strings.Join(parts, "; ")
}

func checkSoakSchedule(r FleetRollout, entries []FleetEntry, now time.Time) error {
	for i, en := range entries {
		expires := en.Operation.Plan.CreatedAt.Add(time.Duration(en.Operation.Plan.Limits.MaxAgeSeconds) * time.Second)
		if !now.Add(time.Duration(i*r.SoakSeconds) * time.Second).Before(expires) {
			return fmt.Errorf("the soak schedule would reach %s after its prepared operation expires; shorten soak_seconds or prepare with a longer target approval window", en.Host.Config.Name)
		}
	}
	return nil
}

func (e *Engine) soak(ctx context.Context, d time.Duration) error {
	if e.fleetSleep != nil {
		return e.fleetSleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Engine) healthGate(ctx context.Context, r FleetRollout, en FleetEntry) string {
	if err := e.soak(ctx, time.Duration(r.SoakSeconds)*time.Second); err != nil {
		return HealthUncertain
	}
	if r.HealthUnit != "" {
		d, err := e.diagnose(ctx, en.Host, FleetCommand{Verb: FleetDiagService, Unit: r.HealthUnit})
		switch {
		case err != nil || d.Status != FleetOK:
			return HealthUncertain
		case d.Service.ActiveState == "failed" || d.Service.ActiveState == "inactive" || d.Service.LoadState != "loaded":
			return HealthFailed
		case d.Service.ActiveState != "active" || len(d.Service.Unrecognized) > 0:
			return HealthUncertain
		}
	}
	if r.HealthFiles {
		for _, file := range en.Operation.Plan.Entries {
			d, err := e.diagnose(ctx, en.Host, FleetCommand{Verb: FleetDiagFingerprint, Path: file.Path})
			if err != nil || d.Status != FleetOK {
				return HealthUncertain
			}
			if d.File.Exists != file.After.Exists || (file.After.Exists && (d.File.SHA256 != file.After.SHA256 || d.File.Bytes != file.After.Bytes)) {
				return HealthFailed
			}
		}
	}
	return HealthPassed
}
