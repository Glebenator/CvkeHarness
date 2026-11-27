//go:build linux || darwin

package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
)

// A temporary root that is writable but not sticky is refused by proc.Env as
// a parent for private directories. Recovery subprocesses (the identity
// probe at startup, the NGINX/sshd validators, the fleet transport) must not
// depend on it: they get a private TMPDIR under the state directory and the
// C locale.
func TestSubprocessesUsePrivateTempAndCLocale(t *testing.T) {
	e, _ := fixture(t)
	ambient := t.TempDir()
	if err := os.Chmod(ambient, 0777); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", ambient)
	t.Setenv("LANG", "de_DE.UTF-8")
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	// A fresh engine runs the identity probe (ioreg on macOS) under this
	// environment.
	e, err := New(context.Background(), e.journal.store, Options{Policy: "test-policy"})
	if err != nil {
		t.Fatalf("engine unavailable with a non-sticky temporary root: %v", err)
	}
	run := e.command(proc.TierA, 10*time.Second)
	run.stdoutCap = 64 << 10
	out, err := run.run(context.Background(), "/usr/bin/env")
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			vars[k] = v
		}
	}
	tmp := filepath.Join(e.assets, "tmp")
	if !strings.HasPrefix(vars["TMPDIR"], tmp+string(filepath.Separator)) || vars["LANG"] != "C" || vars["LC_ALL"] != "C" {
		t.Fatalf("child environment: TMPDIR=%q LANG=%q LC_ALL=%q", vars["TMPDIR"], vars["LANG"], vars["LC_ALL"])
	}
	if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
		t.Fatalf("per-run temporary directory left behind: %v %v", entries, err)
	}
	if fi, err := os.Lstat(tmp); err != nil || fi.Mode().Perm() != 0700 {
		t.Fatalf("private temporary parent: %v %v", fi, err)
	}
}

// A failing identity probe must not block reconciliation or restoration of
// operations already in the journal; only new forward work needs it.
func TestRecordedIdentityKeepsRecoveryAvailable(t *testing.T) {
	e, root := fixture(t)
	ctx := context.Background()
	p := filepath.Join(root, "config")
	put(t, p, "old")
	op := prepare(t, e, Change{Action: "replace", Path: p, Content: "new"})
	if _, err := e.Apply(ctx, op.ID, op.Digest); err != nil {
		t.Fatal(err)
	}
	ready := prepare(t, e, Change{Action: "create", Path: filepath.Join(root, "other"), Content: "x"})
	probe := readMachineID
	t.Cleanup(func() { readMachineID = probe })
	readMachineID = func(fixedCommand) ([]byte, error) { return nil, errors.New("identity probe unavailable") }

	offline, err := New(ctx, e.journal.store, Options{Roots: []string{root}, Policy: "test-policy"})
	if err != nil {
		t.Fatalf("recorded identity not used: %v", err)
	}
	if offline.Target() != e.Target() {
		t.Fatal("recorded identity differs from the probed one")
	}
	if _, err = offline.Prepare(ctx, Request{Changes: []Change{{Action: "create", Path: filepath.Join(root, "new"), Content: "x"}}}); err == nil || !strings.Contains(err.Error(), "identity probe failed") {
		t.Fatalf("prepare without a fresh identity: %v", err)
	}
	if _, err = offline.Apply(ctx, ready.ID, ready.Digest); err == nil || !strings.Contains(err.Error(), "identity probe failed") {
		t.Fatalf("apply without a fresh identity: %v", err)
	}
	if got, err := offline.Reconcile(ctx, op.ID); err != nil || got.Status != Committed {
		t.Fatalf("reconcile: %s %v", got.Status, err)
	}
	got, err := offline.Recover(ctx, op.ID, op.Digest)
	if err != nil || got.Status != Recovered {
		t.Fatalf("recover: %s %v", got.Status, err)
	}
	content(t, p, "old")

	if err = os.Remove(filepath.Join(e.assets, identityFile)); err != nil {
		t.Fatal(err)
	}
	if _, err = New(ctx, e.journal.store, Options{Policy: "test-policy"}); err == nil {
		t.Fatal("engine opened with neither a probe nor a recorded identity")
	}
}

func TestFailedIdentityRefreshRetiresOldRecord(t *testing.T) {
	e, root := fixture(t)
	probe := readMachineID
	t.Cleanup(func() { readMachineID = probe })
	readMachineID = func(fixedCommand) ([]byte, error) { return []byte("different-machine"), nil }
	if err := os.Mkdir(filepath.Join(e.assets, identityFile+".new"), 0700); err != nil {
		t.Fatal(err)
	}
	opts := Options{Roots: []string{root}, Policy: "test-policy"}
	if _, err := New(t.Context(), e.journal.store, opts); err == nil || !strings.Contains(err.Error(), "record executor identity") {
		t.Errorf("refresh error = %v", err)
	}
	readMachineID = func(fixedCommand) ([]byte, error) { return nil, errors.New("probe unavailable") }
	if _, err := New(t.Context(), e.journal.store, opts); err == nil {
		t.Fatal("stale identity used after a failed refresh")
	}
}
