package recovery

import (
	"context"
	"strings"
	"testing"
	"time"
)

// gatedFleet is a fleet whose clock and probe answers the test controls.
// unhealthy names the host whose fingerprint probe reports drift;
// service, when set, is every host's service answer.
type gatedFleet struct {
	*fleetFixture
	sleeps    []time.Duration
	unhealthy string
	service   *ServiceDiagnostic
	probeErr  error
}

func makeGatedFleet(t *testing.T, n int) *gatedFleet {
	t.Helper()
	g := &gatedFleet{fleetFixture: makeFleet(t, n)}
	g.controller.fleetSleep = func(ctx context.Context, d time.Duration) error {
		g.sleeps = append(g.sleeps, d)
		return ctx.Err()
	}
	call := g.controller.fleetCall
	g.controller.fleetCall = func(ctx context.Context, h FleetHostPlan, c FleetCommand, payload []byte) (FleetResponse, error) {
		if c.Verb == FleetDiagService {
			g.calls = append(g.calls, h.Config.Name+":"+c.Verb)
			if g.probeErr != nil {
				return FleetResponse{}, g.probeErr
			}
			if g.service == nil {
				return FleetRefusal(FleetRefused, CodeUnsupported), nil
			}
			s := *g.service
			s.Unit = c.Unit
			return FleetResponse{Protocol: FleetProtocol, Status: FleetOK, Service: &s}, nil
		}
		r, err := call(ctx, h, c, payload)
		if c.Verb == FleetDiagFingerprint && h.Config.Name == g.unhealthy && r.File != nil {
			r.File.SHA256 = sum([]byte("drifted"))
		}
		return r, err
	}
	return g
}

func (g *gatedFleet) prepare(t *testing.T, r FleetRollout) FleetBatch {
	t.Helper()
	b, err := g.controller.PrepareBatch(context.Background(), g.refs, r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (g *gatedFleet) dispatched(host string) bool {
	for _, c := range g.calls {
		if c == host+":"+FleetApply {
			return true
		}
	}
	return false
}

func TestFleetSoakGatePassesBetweenHostsOnly(t *testing.T) {
	g := makeGatedFleet(t, 3)
	b := g.prepare(t, FleetRollout{SoakSeconds: 60, HealthFiles: true})
	b, err := g.controller.ApplyBatch(context.Background(), b.ID, b.Digest)
	if err != nil || b.Status != Committed {
		t.Fatalf("%s %v", b.Status, err)
	}
	if len(g.sleeps) != 2 || g.sleeps[0] != 60*time.Second || g.sleeps[1] != 60*time.Second {
		t.Fatalf("soaks %v, want two 60s soaks between three hosts", g.sleeps)
	}
	for i, o := range b.Outcomes {
		want := HealthPassed
		if i == 2 {
			want = ""
		}
		if o.Health != want || o.Rollout != RolloutApplied {
			t.Fatalf("host%d outcome %+v", i, o)
		}
	}
	for _, p := range g.paths {
		content(t, p, "changed")
	}
}

// The plan's verify step: a soak-gate failure on host 1 prevents dispatch
// to host 2, the batch says exactly which hosts are where, and the applied
// host still restores in reverse order.
func TestFleetSoakGateFailureHaltsBeforeNextHost(t *testing.T) {
	g := makeGatedFleet(t, 3)
	g.unhealthy = "host0"
	b := g.prepare(t, FleetRollout{SoakSeconds: 60, HealthFiles: true})
	ctx := context.Background()
	b, err := g.controller.ApplyBatch(ctx, b.ID, b.Digest)
	if err == nil || b.Status != FleetStopped || !strings.Contains(err.Error(), "health gate after host0 failed") {
		t.Fatalf("%s %v", b.Status, err)
	}
	if g.dispatched("host1") || g.dispatched("host2") || b.Outcomes[1].Dispatched {
		t.Fatalf("later host dispatched after a failed gate: %v", g.calls)
	}
	content(t, g.paths[0], "changed")
	content(t, g.paths[1], "original")
	persisted, err := g.controller.InspectBatch(ctx, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{persisted.Outcomes[0].Rollout, persisted.Outcomes[1].Rollout, persisted.Outcomes[2].Rollout}
	if got[0] != RolloutHaltedAt || got[1] != RolloutNotStarted || got[2] != RolloutNotStarted || persisted.Outcomes[0].Health != HealthFailed || persisted.Outcomes[0].State != Committed {
		t.Fatalf("durable rollout positions %v %+v", got, persisted.Outcomes)
	}
	if want := "halted at: host0 (health failed); not started: host1, host2"; persisted.Summary != want {
		t.Fatalf("summary %q, want %q", persisted.Summary, want)
	}
	if _, err = g.controller.ApplyBatch(ctx, b.ID, b.Digest); err == nil {
		t.Fatal("halted rollout resumed")
	}
	b, err = g.controller.RecoverBatch(ctx, b.ID, b.Digest)
	if err != nil || b.Status != Recovered {
		t.Fatalf("recover %s %v", b.Status, err)
	}
	content(t, g.paths[0], "original")
}

func TestFleetSoakGateUncertainOrUnhealthyServiceHalts(t *testing.T) {
	for name, c := range map[string]struct {
		service *ServiceDiagnostic
		probe   error
		cancel  bool
		want    string
	}{
		"inactive":   {service: &ServiceDiagnostic{LoadState: "loaded", ActiveState: "inactive", SubState: "dead"}, want: HealthFailed},
		"failed":     {service: &ServiceDiagnostic{LoadState: "loaded", ActiveState: "failed", SubState: "failed", Result: "exit-code"}, want: HealthFailed},
		"not found":  {service: &ServiceDiagnostic{LoadState: "not-found", ActiveState: "inactive", SubState: "dead"}, want: HealthFailed},
		"activating": {service: &ServiceDiagnostic{LoadState: "loaded", ActiveState: "activating", SubState: "start"}, want: HealthUncertain},
		// A sub-state this harness does not know is shown, never trusted.
		"unknown sub-state": {service: &ServiceDiagnostic{LoadState: "loaded", ActiveState: "active", SubState: "future-state"}, want: HealthUncertain},
		"unsupported":       {want: HealthUncertain},
		"unreachable":       {probe: context.DeadlineExceeded, want: HealthUncertain},
		"cancelled":         {service: &ServiceDiagnostic{LoadState: "loaded", ActiveState: "active", SubState: "running"}, cancel: true, want: HealthUncertain},
	} {
		t.Run(name, func(t *testing.T) {
			g := makeGatedFleet(t, 2)
			g.service, g.probeErr = c.service, c.probe
			b := g.prepare(t, FleetRollout{SoakSeconds: 30, HealthUnit: "app.service"})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.cancel {
				g.controller.fleetSleep = func(context.Context, time.Duration) error { cancel(); return context.Canceled }
			}
			b, err := g.controller.ApplyBatch(ctx, b.ID, b.Digest)
			if err == nil || b.Status != FleetStopped || b.Outcomes[0].Health != c.want || g.dispatched("host1") {
				t.Fatalf("%s %+v %v (calls %v)", b.Status, b.Outcomes, err, g.calls)
			}
		})
	}
	g := makeGatedFleet(t, 2)
	g.service = &ServiceDiagnostic{LoadState: "loaded", ActiveState: "active", SubState: "running"}
	b := g.prepare(t, FleetRollout{HealthUnit: "app.service"})
	if b, err := g.controller.ApplyBatch(context.Background(), b.ID, b.Digest); err != nil || b.Status != Committed || len(g.sleeps) != 1 || g.sleeps[0] != 0 {
		t.Fatalf("active unit did not pass the gate: %s %v %v", b.Status, err, g.sleeps)
	}
}

// The rollout is reviewed plan: validated, bounded, digest-covered, and
// refused when its soaks would outlive a later host's prepared operation.
func TestFleetRolloutIsReviewedPlan(t *testing.T) {
	g := makeGatedFleet(t, 2)
	for _, bad := range []FleetRollout{{SoakSeconds: -1, HealthFiles: true}, {SoakSeconds: FleetMaxSoakSeconds + 1, HealthFiles: true}, {SoakSeconds: 10}, {HealthUnit: "-H"}, {HealthUnit: "a;b"}} {
		if _, err := g.controller.PrepareBatch(context.Background(), g.refs, bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	// Target operations expire after 900 s by default.
	if _, err := g.controller.PrepareBatch(context.Background(), g.refs, FleetRollout{SoakSeconds: FleetMaxSoakSeconds, HealthFiles: true}); err == nil || !strings.Contains(err.Error(), "expires") {
		t.Fatalf("soak schedule beyond the target approval window accepted: %v", err)
	}
	b := g.prepare(t, FleetRollout{SoakSeconds: 60, HealthUnit: "app.service", HealthFiles: true})
	if b.Digest == batchDigest(b.Target, b.Policy, FleetPlan{Version: b.Plan.Version, CreatedAt: b.Plan.CreatedAt, Limits: b.Plan.Limits, Impact: b.Plan.Impact, Entries: b.Plan.Entries}) {
		t.Fatal("rollout is not covered by the batch digest")
	}
	if want := "apply to 2 host(s) serially; 60 s soak and health check between hosts (app.service active, changed files match their reviewed fingerprints); halts on first failure"; b.Plan.Rollout.Describe(2) != want {
		t.Fatalf("card text %q", b.Plan.Rollout.Describe(2))
	}
}

// After reverse-order recovery the old failed probe is history: the host is
// recovered now, never "halted at".
func TestFleetRecoveredHostIsNotLabelledHalted(t *testing.T) {
	g := makeGatedFleet(t, 2)
	g.unhealthy = "host0"
	b := g.prepare(t, FleetRollout{SoakSeconds: 60, HealthFiles: true})
	ctx := context.Background()
	if _, err := g.controller.ApplyBatch(ctx, b.ID, b.Digest); err == nil {
		t.Fatal("unhealthy gate passed")
	}
	b, err := g.controller.RecoverBatch(ctx, b.ID, b.Digest)
	if err != nil || b.Status != Recovered {
		t.Fatalf("recover %s %v", b.Status, err)
	}
	if b.Outcomes[0].Rollout != RolloutRecovered || b.Outcomes[0].Health != HealthFailed {
		t.Fatalf("recovered host position %+v", b.Outcomes[0])
	}
	if want := "recovered: host0; not started: host1; health gate history: host0 failed"; b.Summary != want {
		t.Fatalf("summary %q, want %q", b.Summary, want)
	}
}

func TestFleetRolloutApplyBudget(t *testing.T) {
	hosts := []FleetHost{{TimeoutSeconds: 10}, {TimeoutSeconds: 20}, {TimeoutSeconds: 30}}
	if got := (FleetRollout{}).ApplyBudget(hosts); got != 60*time.Second {
		t.Fatalf("ungated budget %s", got)
	}
	// Two soaks (none after the last host) plus one transport timeout per host.
	if got := (FleetRollout{SoakSeconds: 120, HealthFiles: true}).ApplyBudget(hosts); got != 300*time.Second {
		t.Fatalf("gated budget %s", got)
	}
	if got := (FleetRollout{SoakSeconds: 120, HealthFiles: true}).ApplyBudget(hosts[:1]); got != 10*time.Second {
		t.Fatalf("single host budget %s", got)
	}
}
