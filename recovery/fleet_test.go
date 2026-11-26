package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fleetFixture struct {
	controller *Engine
	targets    []*Engine
	paths      []string
	refs       []FleetReference
	calls      []string
	loseHost   string
	failRepair bool
	// refuse makes a host's target authorizer refuse verb (host:verb) with
	// a typed code, as a target whose policy says ask or deny does.
	refuse map[string]string
}

func makeFleet(t *testing.T, n int) *fleetFixture {
	t.Helper()
	c, _ := fixture(t)
	f := &fleetFixture{controller: c}
	dir := filepath.Dir(c.journal.store.Path())
	bin := filepath.Join(dir, "ssh-fixture")
	if err := os.WriteFile(bin, []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		e, root := fixture(t)
		e.target = sum([]byte(fmt.Sprintf("synthetic-target-%d", i)))
		p := filepath.Join(root, "config")
		put(t, p, "original")
		op := prepare(t, e, Change{Action: "replace", Path: p, Content: "changed"})
		key, known := filepath.Join(dir, fmt.Sprintf("key%d", i)), filepath.Join(dir, fmt.Sprintf("known%d", i))
		for _, file := range []string{key, known} {
			if err := os.WriteFile(file, []byte("private fixture"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		host := FleetHost{Name: fmt.Sprintf("host%d", i), Address: "127.0.0.1", Port: 22, User: "root", ExpectedTarget: e.target, SSHBinary: bin, IdentityFile: key, KnownHostsFile: known, TimeoutSeconds: 5}
		c.fleet.Hosts = append(c.fleet.Hosts, host)
		f.targets = append(f.targets, e)
		f.paths = append(f.paths, p)
		f.refs = append(f.refs, FleetReference{Host: host.Name, ID: op.ID, Digest: op.Digest})
	}
	c.fleetCall = func(ctx context.Context, h FleetHostPlan, cmd FleetCommand, payload []byte) (FleetResponse, error) {
		f.calls = append(f.calls, h.Config.Name+":"+cmd.Verb)
		var target *Engine
		for _, e := range f.targets {
			if e.target == h.Config.ExpectedTarget {
				target = e
			}
		}
		if target == nil {
			return FleetResponse{}, fmt.Errorf("wrong target")
		}
		if cmd.Verb == FleetRecover && f.failRepair {
			return FleetResponse{}, errors.New("repair transport failed")
		}
		authorize := func(_ context.Context, verb string, _ Operation) error {
			if code := f.refuse[h.Config.Name+":"+verb]; code != "" {
				return &FleetAuthError{Code: code, Reason: "target policy: " + code}
			}
			return nil
		}
		r := target.ServeFleet(ctx, cmd, bytes.NewReader(payload), authorize)
		if cmd.Verb == FleetApply && h.Config.Name == f.loseHost && r.Status == FleetOK {
			return FleetResponse{}, errors.New("lost acknowledgement after apply")
		}
		return wire(t, r), nil
	}
	return f
}

// wire round-trips a response through JSON, as the SSH transport does.
func wire(t *testing.T, r FleetResponse) FleetResponse {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var out FleetResponse
	if err = json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *fleetFixture) prepare(t *testing.T) FleetBatch {
	t.Helper()
	b, err := f.controller.PrepareBatch(context.Background(), f.refs, FleetRollout{})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFleetLostAckStopsLaterHostAndOfflineRecovery(t *testing.T) {
	f := makeFleet(t, 2)
	b := f.prepare(t)
	ctx := context.Background()
	f.loseHost = "host0"
	b, err := f.controller.ApplyBatch(ctx, b.ID, b.Digest)
	if err == nil || b.Status != Unknown {
		t.Fatalf("%s %v", b.Status, err)
	}
	content(t, f.paths[0], "changed")
	content(t, f.paths[1], "original")
	if b.Outcomes[1].Dispatched {
		t.Fatal("later host dispatched")
	}
	if _, err = f.controller.ApplyBatch(ctx, b.ID, b.Digest); err == nil {
		t.Fatal("uncertain apply retried")
	}
	// Reload the persisted controller without model/fleet config; saved identity
	// bindings and exact target references still support inspection/restoration.
	e, err := New(context.Background(), f.controller.journal.store, Options{})
	if err != nil {
		t.Fatal(err)
	}
	e.fleetCall = f.controller.fleetCall
	b, err = e.ReconcileBatch(ctx, b.ID)
	if err != nil || b.Status != FleetStopped || b.Outcomes[0].State != Committed {
		t.Fatalf("reconcile %s %v", b.Status, err)
	}
	b, err = e.RecoverBatch(ctx, b.ID, b.Digest)
	if err != nil || b.Status != Recovered {
		t.Fatalf("recover %s %v", b.Status, err)
	}
	content(t, f.paths[0], "original")
	content(t, f.paths[1], "original")
	if b.Outcomes[0].Repairs != 1 || b.Outcomes[1].Repairs != 0 {
		t.Fatal(b.Outcomes)
	}
	if _, err = e.RecoverBatch(ctx, b.ID, b.Digest); err != nil {
		t.Fatal(err)
	}
	if _, err = f.controller.PrepareBatch(ctx, f.refs, FleetRollout{}); err == nil {
		t.Fatal("claimed target references reused")
	}
}

func TestFleetRepairBudgetDurableAndNoRewrap(t *testing.T) {
	f := makeFleet(t, 1)
	b := f.prepare(t)
	ctx := context.Background()
	b, err := f.controller.ApplyBatch(ctx, b.ID, b.Digest)
	if err != nil {
		t.Fatal(err)
	}
	f.failRepair = true
	for i := 1; i <= 2; i++ {
		b, err = f.controller.RecoverBatch(ctx, b.ID, b.Digest)
		if err == nil || b.Outcomes[0].Repairs != i {
			t.Fatalf("attempt %d %v %v", i, b.Outcomes, err)
		}
	}
	before := len(f.calls)
	b, err = f.controller.RecoverBatch(ctx, b.ID, b.Digest)
	if err == nil || !strings.Contains(err.Error(), "repair-attempt limit") || b.Status != RecoveryFailed {
		t.Fatalf("%v %s", err, b.Status)
	}
	for _, call := range f.calls[before:] {
		if strings.HasSuffix(call, ":recover") {
			t.Fatal("budget exceeded")
		}
	}
	// A different controller engine sharing the durable store cannot reset count.
	e, err := New(context.Background(), f.controller.journal.store, Options{})
	if err != nil {
		t.Fatal(err)
	}
	e.fleetCall = f.controller.fleetCall
	if _, err = e.RecoverBatch(ctx, b.ID, b.Digest); err == nil || !strings.Contains(err.Error(), "repair-attempt limit") {
		t.Fatal(err)
	}
	content(t, f.paths[0], "changed")
}

func TestFleetDispatchCrashStages(t *testing.T) {
	for _, stage := range []string{"fleet_dispatched", "fleet_responded", "fleet_recorded", "fleet_repair_dispatched", "fleet_repair_responded"} {
		t.Run(stage, func(t *testing.T) {
			f := makeFleet(t, 2)
			b := f.prepare(t)
			ctx := context.Background()
			crash := errors.New("process died")
			f.controller.fault = func(s string, i int) error {
				if s == stage {
					return crash
				}
				return nil
			}
			b, err := f.controller.ApplyBatch(ctx, b.ID, b.Digest)
			if strings.Contains(stage, "repair") {
				if err != nil {
					t.Fatal(err)
				}
				b, err = f.controller.RecoverBatch(ctx, b.ID, b.Digest)
			}
			if !errors.Is(err, crash) {
				t.Fatal(err)
			}
			persisted, err := f.controller.InspectBatch(ctx, b.ID)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(stage, "repair") {
				if persisted.Outcomes[1].Repairs != 1 {
					t.Fatal(persisted.Outcomes)
				}
			} else if !persisted.Outcomes[0].Dispatched || persisted.Outcomes[1].Dispatched {
				t.Fatal(persisted.Outcomes)
			}
			f.controller.fault = nil
			if _, err = f.controller.ApplyBatch(ctx, b.ID, b.Digest); err == nil {
				t.Fatal("crashed dispatch was replayed")
			}
			b, err = f.controller.ReconcileBatch(ctx, b.ID)
			if err != nil {
				t.Fatal(err)
			}
			if stage == "fleet_dispatched" {
				if b.Outcomes[0].State != Unknown {
					t.Fatal("ready inspection wrongly proved no in-flight command")
				}
				content(t, f.paths[0], "original")
				b, err = f.controller.RecoverBatch(ctx, b.ID, b.Digest)
				if err != nil || b.Status != Recovered {
					t.Fatalf("pre-dispatch cancellation: %s %v", b.Status, err)
				}
				if _, err = f.targets[0].Apply(ctx, f.refs[0].ID, f.refs[0].Digest); err == nil {
					t.Fatal("late apply ran after cancellation")
				}
			} else {
				b, err = f.controller.RecoverBatch(ctx, b.ID, b.Digest)
				if err != nil || b.Status != Recovered {
					t.Fatalf("%s %v", b.Status, err)
				}
				content(t, f.paths[0], "original")
				content(t, f.paths[1], "original")
			}
		})
	}
}

func TestFleetAggregateBoundsAndTargetClaims(t *testing.T) {
	for _, kind := range []string{"hosts", "files", "bytes", "duplicate", "identity", "digest"} {
		t.Run(kind, func(t *testing.T) {
			f := makeFleet(t, 2)
			switch kind {
			case "hosts":
				f.controller.fleet.Limits.MaxHosts = 1
			case "files":
				f.controller.fleet.Limits.MaxFiles = 1
			case "bytes":
				f.controller.fleet.Limits.MaxBytes = 20
			case "duplicate":
				f.refs[1] = f.refs[0]
			case "identity":
				f.controller.fleet.Hosts[0].ExpectedTarget = sum([]byte("wrong"))
			case "digest":
				f.refs[0].Digest = strings.Repeat("0", 64)
			}
			if _, err := f.controller.PrepareBatch(context.Background(), f.refs, FleetRollout{}); err == nil {
				t.Fatal("invalid batch accepted")
			}
			for _, p := range f.paths {
				content(t, p, "original")
			}
		})
	}
	f := makeFleet(t, 1)
	b := f.prepare(t)
	if _, err := f.controller.PrepareBatch(context.Background(), f.refs, FleetRollout{}); err == nil || !strings.Contains(err.Error(), "already belongs") {
		t.Fatalf("claim not enforced: %v", err)
	}
	// A denied duplicate preparation must leave the original batch usable.
	if _, err := f.controller.ApplyBatch(context.Background(), b.ID, b.Digest); err != nil {
		t.Fatal(err)
	}
}

func TestFleetCurrentPolicyAndTransportBinding(t *testing.T) {
	for _, change := range []string{"policy", "transport", "budget", "digest"} {
		t.Run(change, func(t *testing.T) {
			f := makeFleet(t, 1)
			b := f.prepare(t)
			digest := b.Digest
			switch change {
			case "policy":
				f.controller.policy = "new"
			case "transport":
				f.controller.fleet.Hosts[0].Port++
			case "budget":
				f.controller.fleet.Limits.MaxBytes = 1
			case "digest":
				digest = strings.Repeat("0", 64)
			}
			if _, err := f.controller.ApplyBatch(context.Background(), b.ID, digest); err == nil {
				t.Fatal("changed authorization applied")
			}
			content(t, f.paths[0], "original")
		})
	}
}

func TestFleetSSHFixedArgumentsAndAssetBinding(t *testing.T) {
	f := makeFleet(t, 1)
	h := f.controller.fleet.Hosts[0]
	apply := FleetCommand{Verb: FleetApply, Target: h.ExpectedTarget, ID: f.refs[0].ID, Digest: f.refs[0].Digest}
	args, err := fleetSSHArguments(h, apply)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, required := range []string{"-F none", "StrictHostKeyChecking=yes", "IdentityAgent=none", "ControlPath=none", "CertificateFile=none"} {
		if !strings.Contains(joined, required) {
			t.Fatal(required)
		}
	}
	if args[len(args)-1] != "cvke-fleet/1 apply "+h.ExpectedTarget+" "+f.refs[0].ID+" "+f.refs[0].Digest || args[len(args)-3] != "--" {
		t.Fatalf("remote command is not one canonical protocol line: %q", args[len(args)-3:])
	}
	for _, bad := range []FleetCommand{
		{Verb: FleetApply, Target: strings.Repeat("0", 64), ID: f.refs[0].ID, Digest: f.refs[0].Digest},
		{Verb: FleetApply, Target: h.ExpectedTarget, ID: f.refs[0].ID + ";id", Digest: f.refs[0].Digest},
		{Verb: "sh", Target: h.ExpectedTarget},
	} {
		if _, err = fleetSSHArguments(h, bad); err == nil {
			t.Fatalf("remote request accepted: %+v", bad)
		}
	}
	h = f.controller.fleet.Hosts[0]
	p, err := captureFleetHost(h)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(h.KnownHostsFile, []byte("replaced"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = callFleetSSH(context.Background(), f.controller.assets, p, apply, nil); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatal(err)
	}
	if err = os.Remove(h.IdentityFile); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(h.KnownHostsFile, h.IdentityFile); err != nil {
		t.Fatal(err)
	}
	if _, err = captureFleetHost(h); err == nil {
		t.Fatal("symlink identity accepted")
	}
}

// The immutable plan is written once: a later save never re-submits it, so
// an in-memory change cannot reach the journal, and a stale revision loses
// the compare-and-swap.
func TestFleetStoreRejectsImmutableRewrite(t *testing.T) {
	f := makeFleet(t, 1)
	b := f.prepare(t)
	ctx := context.Background()
	b.Plan.Impact.Files++
	if err := f.controller.saveBatch(ctx, &b, Applying, "", nil); err != nil {
		t.Fatal(err)
	}
	persisted, err := f.controller.InspectBatch(ctx, b.ID)
	if err != nil || persisted.Plan.Impact.Files != b.Plan.Impact.Files-1 {
		t.Fatalf("immutable plan rewritten: %+v %v", persisted.Plan.Impact, err)
	}
	r, err := f.controller.journal.getBatch(ctx, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	stale := r
	if err = f.controller.journal.saveBatch(ctx, &r, Verifying, "", r.Progress, nil); err != nil {
		t.Fatal(err)
	}
	if err = f.controller.journal.saveBatch(ctx, &stale, Verifying, "", stale.Progress, nil); err == nil {
		t.Fatal("stale state update accepted")
	}
	if err = f.controller.journal.saveBatch(ctx, &r, Verifying, "", r.Progress, []BatchClaim{{Target: "t", OperationID: "o"}}); err == nil {
		t.Fatal("claims altered after creation")
	}
}

func TestFleetServiceCountAndCheckedByteTotals(t *testing.T) {
	entries := []FleetEntry{{Operation: Operation{OperationRecord: OperationRecord{Target: "one"}, Plan: Manifest{Service: &ServicePlan{}, Entries: []Entry{{Before: Fingerprint{Bytes: 8}, After: Fingerprint{Bytes: 7}}}}}}, {Operation: Operation{OperationRecord: OperationRecord{Target: "two"}, Plan: Manifest{Service: &ServicePlan{}, Entries: []Entry{{Before: Fingerprint{Bytes: 8}, After: Fingerprint{Bytes: 7}}}}}}}
	i, err := measureFleet(entries)
	if err != nil || i.Services != 2 || i.Bytes != 30 {
		t.Fatalf("%+v %v", i, err)
	}
	l := DefaultFleetLimits()
	l.MaxServices = 1
	if i.within(l) {
		t.Fatal("service budget exceeded")
	}
	entries[0].Operation.Plan.Entries[0].Before.Bytes = 1 << 62
	if _, err = measureFleet(entries); err == nil {
		t.Fatal("overflowing target impact accepted")
	}
}

// A rollout stopped before its first dispatch has restored nothing: neither
// reconcile nor recover may report it Recovered while every target
// operation is still prepared.
func TestFleetStoppedBeforeDispatchIsNotRecovered(t *testing.T) {
	f := makeFleet(t, 2)
	b := f.prepare(t)
	ctx := context.Background()
	call, inspects := f.controller.fleetCall, 0
	f.controller.fleetCall = func(ctx context.Context, h FleetHostPlan, c FleetCommand, payload []byte) (FleetResponse, error) {
		if c.Verb == FleetInspect {
			inspects++
			if inspects == 3 { // host0's pre-dispatch re-inspection
				return FleetResponse{}, errors.New("transport down")
			}
		}
		return call(ctx, h, c, payload)
	}
	b, err := f.controller.ApplyBatch(ctx, b.ID, b.Digest)
	if err == nil || b.Status != FleetStopped || b.Outcomes[0].Dispatched || b.Outcomes[1].Dispatched {
		t.Fatalf("apply %s %v %+v", b.Status, err, b.Outcomes)
	}
	b, err = f.controller.ReconcileBatch(ctx, b.ID)
	if err != nil || b.Status != FleetStopped {
		t.Fatalf("reconcile of an undispatched batch: %s %v", b.Status, err)
	}
	if !strings.Contains(b.Problem, "still prepared") || !strings.Contains(b.Problem, "host0") || !strings.Contains(b.Problem, "host1") {
		t.Fatalf("reconcile problem %q does not report the still-prepared operations", b.Problem)
	}
	b, err = f.controller.RecoverBatch(ctx, b.ID, b.Digest)
	if err == nil || b.Status != FleetStopped {
		t.Fatalf("recover of an undispatched batch: %s %v", b.Status, err)
	}
	for i, target := range f.targets {
		op, err := target.Inspect(ctx, f.refs[i].ID)
		if err != nil || op.Status != Ready {
			t.Fatalf("target %d: %s %v", i, op.Status, err)
		}
	}
}

// A target whose own policy refuses the controller's apply has run
// nothing: the rollout stops cleanly at that host, which is reported as
// never dispatched (not as an unknown outcome), and the controller says how
// the target can delegate.
func TestFleetTargetPolicyRefusalStopsRollout(t *testing.T) {
	for _, code := range []string{CodeLocalApproval, CodePolicyDenied} {
		f := makeFleet(t, 2)
		b := f.prepare(t)
		ctx := context.Background()
		f.refuse = map[string]string{"host1:" + FleetApply: code}
		b, err := f.controller.ApplyBatch(ctx, b.ID, b.Digest)
		if err == nil || b.Status != FleetStopped || !b.Outcomes[0].Dispatched || b.Outcomes[1].Dispatched || b.Outcomes[1].State != Ready {
			t.Fatalf("%s: apply %s %v %+v", code, b.Status, err, b.Outcomes)
		}
		if !strings.Contains(err.Error(), code) || (code == CodeLocalApproval && !strings.Contains(err.Error(), "remote.mutations: allow")) {
			t.Fatalf("%s: refusal not explained: %v", code, err)
		}
		content(t, f.paths[0], "changed")
		content(t, f.paths[1], "original")
		if b, err = f.controller.ReconcileBatch(ctx, b.ID); err != nil || b.Status != FleetStopped || !strings.Contains(b.Problem, "host1") {
			t.Fatalf("%s: reconcile %s %q %v", code, b.Status, b.Problem, err)
		}
		if b, err = f.controller.RecoverBatch(ctx, b.ID, b.Digest); err != nil || b.Status != Recovered {
			t.Fatalf("%s: recover %s %v", code, b.Status, err)
		}
		content(t, f.paths[0], "original")
	}
}

// A target refusing restoration keeps its operation as inspected; the
// attempt does not consume a repair.
func TestFleetTargetPolicyRefusesRecover(t *testing.T) {
	f := makeFleet(t, 1)
	b := f.prepare(t)
	ctx := context.Background()
	b, err := f.controller.ApplyBatch(ctx, b.ID, b.Digest)
	if err != nil || b.Status != Committed {
		t.Fatalf("apply %s %v", b.Status, err)
	}
	f.refuse = map[string]string{"host0:" + FleetRecover: CodeLocalApproval}
	b, err = f.controller.RecoverBatch(ctx, b.ID, b.Digest)
	if err == nil || !strings.Contains(err.Error(), "remote.mutations: allow") || b.Status != RecoveryFailed || b.Outcomes[0].State != Committed || b.Outcomes[0].Repairs != 0 {
		t.Fatalf("recover %s %v %+v", b.Status, err, b.Outcomes)
	}
	content(t, f.paths[0], "changed")
	f.refuse = nil
	if b, err = f.controller.RecoverBatch(ctx, b.ID, b.Digest); err != nil || b.Status != Recovered {
		t.Fatalf("recover after delegation %s %v", b.Status, err)
	}
}

// The target asks its authorizer before preparing anything, with the
// requested paths, and fails closed without one.
func TestFleetServePrepareIsAuthorized(t *testing.T) {
	f := makeFleet(t, 1)
	e := f.targets[0]
	ctx := context.Background()
	payload := `{"changes":[{"action":"replace","path":"` + f.paths[0] + `","content":"x"}],"service":""}`
	var seen []Operation
	refuse := func(_ context.Context, verb string, op Operation) error {
		if verb != FleetPrepare {
			t.Fatalf("verb %s", verb)
		}
		seen = append(seen, op)
		return &FleetAuthError{Code: CodeLocalApproval, Reason: "needs local approval"}
	}
	r := e.ServeFleet(ctx, FleetCommand{Verb: FleetPrepare, Target: e.target}, strings.NewReader(payload), refuse)
	if r.Status != FleetRefused || r.Code != CodeLocalApproval || r.Operation != nil || r.Detail != "needs local approval" {
		t.Fatalf("refused prepare %+v", r)
	}
	if len(seen) != 1 || len(seen[0].Plan.Entries) != 1 || seen[0].Plan.Entries[0].Path != f.paths[0] || seen[0].Plan.Entries[0].Action != "replace" || seen[0].ID != "" {
		t.Fatalf("authorizer saw %+v", seen)
	}
	r = e.ServeFleet(ctx, FleetCommand{Verb: FleetPrepare, Target: e.target}, strings.NewReader(payload), nil)
	if r.Status != FleetRefused || r.Code != CodeNotAuthorized {
		t.Fatalf("unauthorized prepare %+v", r)
	}
	r = e.ServeFleet(ctx, FleetCommand{Verb: FleetPrepare, Target: e.target}, strings.NewReader(payload), func(context.Context, string, Operation) error { return errors.New("untyped") })
	if r.Code != CodeNotAuthorized {
		t.Fatalf("untyped refusal %+v", r)
	}
	if ops, err := e.List(ctx); err != nil || len(ops) != 1 {
		t.Fatalf("a refused prepare journaled an operation: %d %v", len(ops), err)
	}
}
