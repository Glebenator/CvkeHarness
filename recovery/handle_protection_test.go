//go:build linux || darwin

package recovery

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The protection rules apply to what was actually opened, not only to the
// spelling: a parent handle that is (or lies inside) a protected asset
// directory is refused whatever path it was reached by.
func TestOpenedHandleIsCheckedAgainstProtectedIdentities(t *testing.T) {
	e, root := fixture(t)
	ids := e.protectedIDs()
	state, err := openDirectory(filepath.Dir(e.assets))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	// The spelled path is an ordinary reviewed path inside the root; the
	// handle is the state directory.
	if err := e.verifyHandle(ids, state, filepath.Join(root, "config"), Fingerprint{}); err == nil || !strings.Contains(err.Error(), "protected") {
		t.Fatalf("state directory handle accepted: %v", err)
	}
	private, err := openDirectory(e.assets)
	if err != nil {
		t.Fatal(err)
	}
	defer private.Close()
	if err := e.verifyHandle(ids, private, filepath.Join(root, "config"), Fingerprint{}); err == nil {
		t.Fatal("handle inside the state directory accepted")
	}
	target, err := openDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := e.verifyHandle(ids, target, filepath.Join(root, "config"), Fingerprint{}); err != nil {
		t.Fatalf("ordinary target refused: %v", err)
	}
	// A target file whose identity is the running executable is refused
	// even when its path differs.
	exe := filepath.Join(root, "cvkeharness")
	put(t, exe, "fixture executable")
	e.executable = filepath.Join(root, "elsewhere", "cvkeharness")
	ids = e.protectedIDs()
	fi, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	ids.files[keyOfInfo(fi)] = exe
	got, _, err := readRegular(target, "cvkeharness", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.verifyHandle(ids, target, filepath.Join(root, "other-name"), got); err == nil || !strings.Contains(err.Error(), "protected") {
		t.Fatalf("protected file identity accepted: %v", err)
	}
}

// On a case-insensitive volume a case variant reaches the running
// executable while its spelling differs from the recorded path; the
// identity check refuses it.
func TestExecutableCaseVariantRefused(t *testing.T) {
	e, root := fixture(t)
	dir := filepath.Join(root, "bin")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "cvkeharness")
	put(t, exe, "fixture executable")
	variant := filepath.Join(root, "BIN", "cvkeharness")
	if _, err := os.Stat(variant); err != nil {
		t.Skip("case-sensitive filesystem")
	}
	e.executable = exe
	if _, err := e.Prepare(context.Background(), Request{Changes: []Change{{Action: "replace", Path: variant, Content: "replaced"}}}); err == nil || !strings.Contains(err.Error(), "protected") {
		t.Fatalf("executable reachable through a case variant: %v", err)
	}
	content(t, exe, "fixture executable")
}

// Private directories descend from a state directory nobody else can
// write; otherwise another principal could rename entries mid-creation.
func TestPrivateDirectoriesRequireSecureStateDirectory(t *testing.T) {
	e, _ := fixture(t)
	state := filepath.Dir(e.assets)
	if err := os.Chmod(state, 0770); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(state, 0700) })
	if _, err := e.locked(); err == nil || !strings.Contains(err.Error(), "not group/other-writable") {
		t.Fatalf("group-writable state directory accepted: %v", err)
	}
}

// A symlink planted as a private directory is never followed, and nothing
// is created where it points.
func TestPrivateDirectoryCreationNeverFollowsSymlinks(t *testing.T) {
	e, root := fixture(t)
	elsewhere := t.TempDir()
	if err := os.RemoveAll(e.assets); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, e.assets); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "config")
	put(t, p, "x")
	if _, err := e.Prepare(context.Background(), Request{Changes: []Change{{Action: "replace", Path: p, Content: "y"}}}); err == nil {
		t.Fatal("symlinked private directory used")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatalf("created through a symlink: %v", entries)
	}
}

// Offline recovery restores within the scope reviewed at preparation even
// after the operator narrows the allowed roots (apply is refused).
func TestRecoveryKeepsOriginalScopeAfterRootsNarrowed(t *testing.T) {
	e, root := fixture(t)
	ctx := context.Background()
	p := filepath.Join(root, "config")
	put(t, p, "old")
	op := prepare(t, e, Change{Action: "replace", Path: p, Content: "new"})
	pending := prepare(t, e, Change{Action: "create", Path: filepath.Join(root, "later"), Content: "x"})
	if _, err := e.Apply(ctx, op.ID, op.Digest); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(root), "other")
	if err := os.Mkdir(other, 0700); err != nil {
		t.Fatal(err)
	}
	narrowed, err := New(ctx, e.journal.store, Options{Roots: []string{other}, Policy: "test-policy"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = narrowed.Apply(ctx, pending.ID, pending.Digest); err == nil || !strings.Contains(err.Error(), "outside operator-configured recovery roots") {
		t.Fatalf("apply outside the narrowed roots: %v", err)
	}
	got, err := narrowed.Recover(ctx, op.ID, op.Digest)
	if err != nil || got.Status != Recovered {
		t.Fatalf("recover after narrowing: %s %v", got.Status, err)
	}
	content(t, p, "old")
}
