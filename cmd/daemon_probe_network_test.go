package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/scheduler"
)

// I4: --probe-network loopback lets a probe reach a loopback HTTP service,
// the setting is covered by the pin MAC, and the default stays no-network.
func TestProbeNetworkLoopbackIsPinnedAndReachesLoopback(t *testing.T) {
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	}))
	defer health.Close()
	_, work := setupRunHome(t, health, "")
	curl := "/usr/bin/curl"
	if runtime.GOOS == "windows" {
		t.Skip("no system curl fixture")
	}
	argv, _ := json.Marshal([]string{curl, "-fsS", "--max-time", "5", health.URL})
	add := func(name string, extra ...string) (int, string, string) {
		args := append([]string{"jobs", "add", "--name", name, "--schedule", "every 1h", "--prompt", "Check health.",
			"--probe", string(argv), "--probe-stdout", "^ok"}, extra...)
		return runRootCmd(t, args...)
	}
	code, _, errOut := add("loopback", "--probe-network", "loopback")
	if !sandbox.LoopbackSupported {
		if code == 0 || !strings.Contains(errOut, "--probe-network loopback is not available on "+runtime.GOOS) {
			t.Fatalf("unsupported platform accepted loopback: exit %d, %s", code, errOut)
		}
		return
	}
	if code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := add("offline"); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := add("bad", "--probe-network", "any"); code == 0 || !strings.Contains(errOut, `"none" or "loopback"`) {
		t.Fatalf("unknown network accepted: exit %d, %s", code, errOut)
	}
	ctx := t.Context()
	db, store, err := openJobs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg, err := loadJobConfig()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := jobAuthority(ctx, db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	all, err := store.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]scheduler.Job{}
	for _, j := range all {
		byName[j.Name] = j
	}
	loopback, offline := byName["loopback"], byName["offline"]
	if loopback.Probe == nil || loopback.Probe.Network != scheduler.ProbeNetworkLoopback || offline.Probe == nil || offline.Probe.Network != "" {
		t.Fatalf("probes = %+v / %+v", loopback.Probe, offline.Probe)
	}
	if code, out, _ := runRootCmd(t, "jobs", "show", loopback.ID); code != 0 || !strings.Contains(out, "network loopback (this machine only)") {
		t.Fatalf("jobs show loopback: %s", out)
	}
	if code, out, _ := runRootCmd(t, "jobs", "show", offline.ID); code != 0 || !strings.Contains(out, "network none") {
		t.Fatalf("jobs show offline: %s", out)
	}

	if st := sandbox.Default().Status(); runtime.GOOS == "darwin" && st.Available {
		newSandboxRunner = sandbox.Default
		if got := runJobProbe(ctx, cfg, loopback.Probe, work); got.sandboxUnavailable || got.result.Health != scheduler.ProbeHealthy {
			t.Fatalf("loopback probe = %+v, output %s", got.result, got.output)
		}
		if got := runJobProbe(ctx, cfg, offline.Probe, work); got.sandboxUnavailable || got.result.Health == scheduler.ProbeHealthy {
			t.Fatalf("no-network probe reached the service: %+v", got.result)
		}
	} else {
		t.Logf("real sandbox unavailable (%s); skipped the live probe", st.Reason)
	}

	if status, err := loopback.CheckPins(ctx, auth); err != nil || status != scheduler.PinsCurrent {
		t.Fatalf("pins before tamper = %q, %v", status, err)
	}
	// Granting network to the offline probe, or dropping it from the
	// loopback one, each break the pin MAC.
	for id, update := range map[string]string{
		offline.ID:  `UPDATE scheduler_jobs SET probe_spec=substr(probe_spec,1,length(probe_spec)-1)||',"network":"loopback"}' WHERE id=?`,
		loopback.ID: `UPDATE scheduler_jobs SET probe_spec=replace(probe_spec,',"network":"loopback"','') WHERE id=?`,
	} {
		if _, err := db.Exec(ctx, update, id); err != nil {
			t.Fatal(err)
		}
		tampered, err := store.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if tampered.Probe == nil || (tampered.Probe.Network == "") != (id == loopback.ID) {
			t.Fatalf("tamper did not flip the network: %+v", tampered.Probe)
		}
		if status, err := tampered.CheckPins(ctx, auth); err != nil || status != scheduler.PinsIntegrityFailed {
			t.Fatalf("pins after flipping the network = %q, %v", status, err)
		}
	}
}
