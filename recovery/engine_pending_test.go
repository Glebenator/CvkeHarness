package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pendingFiles lists every staging file beside the targets in dir.
func pendingFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".pending") {
			out = append(out, entry.Name())
		}
	}
	return out
}

// Every failure between creating the staging file and renaming it over the
// reviewed path must remove the staging file and leave the target as it was.
func TestStagingFailuresLeaveNoPendingFile(t *testing.T) {
	injected := errors.New("injected fault")
	for name, tc := range map[string]struct {
		stage  string
		act    func(t *testing.T, target string) error
		target string // expected target content afterwards
	}{
		"fault after staging":      {stage: "staged", act: func(*testing.T, string) error { return injected }, target: "a0"},
		"fault after recheck":      {stage: "rechecked", act: func(*testing.T, string) error { return injected }, target: "a0"},
		"recheck content conflict": {stage: "staged", act: func(t *testing.T, target string) error { put(t, target, "concurrent"); return nil }, target: "concurrent"},
		"recheck identity change": {stage: "staged", act: func(t *testing.T, target string) error {
			// Same bytes and mode, new inode: identity verification must fail.
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
			put(t, target, "a0")
			return nil
		}, target: "a0"},
		"recheck target vanished": {stage: "staged", act: func(t *testing.T, target string) error {
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		"rename refused": {stage: "rechecked", act: func(t *testing.T, target string) error {
			// A non-empty directory now occupies the reviewed name.
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(target, 0700); err != nil {
				t.Fatal(err)
			}
			put(t, filepath.Join(target, "occupant"), "x")
			return nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e, root := fixture(t)
			a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
			put(t, a, "a0")
			put(t, b, "b0")
			ctx := context.Background()
			op := prepare(t, e, Change{Action: "replace", Path: b, Content: "b1"}, Change{Action: "replace", Path: a, Content: "a1"})
			fired, actErr := false, error(nil)
			e.fault = func(stage string, index int) error {
				if stage == tc.stage && index == 1 {
					if names := pendingFiles(t, root); len(names) != 1 || names[0] != pendingName(op.ID, 1) {
						t.Fatalf("staging file not present at %s: %v", stage, names)
					}
					fired = true
					actErr = tc.act(t, a)
					return actErr
				}
				return nil
			}
			got, err := e.Apply(ctx, op.ID, op.Digest)
			if err == nil || !fired {
				t.Fatalf("fault did not fail the apply: fired=%v err=%v", fired, err)
			}
			if actErr != nil && !errors.Is(err, actErr) {
				t.Fatalf("original error masked: %v", err)
			}
			if got.Status != Unknown {
				t.Fatalf("status %s", got.Status)
			}
			if names := pendingFiles(t, root); len(names) != 0 {
				t.Fatalf("orphaned staging files: %v", names)
			}
			if tc.target != "" {
				content(t, a, tc.target)
			} else if i, err := os.Lstat(a); err == nil && i.Mode().IsRegular() {
				t.Fatal("engine created the target")
			}
			content(t, b, "b1") // the first entry committed before the fault
		})
	}
}

// A process that dies between staging and rename leaves the staging file on
// disk. Reconcile and recover remove exactly that operation's files.
func TestReconcileAndRecoverRemoveOrphanedPendingFiles(t *testing.T) {
	type crash struct{}
	for _, via := range []string{"reconcile", "recover"} {
		t.Run(via, func(t *testing.T) {
			e, root := fixture(t)
			a := filepath.Join(root, "a")
			put(t, a, "a0")
			ctx := context.Background()
			op := prepare(t, e, Change{Action: "replace", Path: a, Content: "a1"})
			e.fault = func(stage string, _ int) error {
				if stage == "rechecked" {
					panic(crash{}) // no error path runs: models process death
				}
				return nil
			}
			func() {
				defer func() {
					if _, ok := recover().(crash); !ok {
						t.Fatal("apply did not reach the injected crash")
					}
				}()
				_, _ = e.Apply(ctx, op.ID, op.Digest)
			}()
			if names := pendingFiles(t, root); len(names) != 1 {
				t.Fatalf("crash left %v", names)
			}
			// Names that are not this operation's own staging files stay.
			decoys := []string{
				".cvkeharness-" + strings.Repeat("f", 32) + "-0000.pending", // another operation
				pendingName(op.ID, 1), // an index this plan does not have
				"a.pending",
				pendingName(op.ID, 0) + "x",
			}
			for _, name := range decoys {
				put(t, filepath.Join(root, name), "keep")
			}
			fresh, err := New(ctx, e.journal.store, Options{Roots: []string{root}, Policy: "test-policy"})
			if err != nil {
				t.Fatal(err)
			}
			got, err := fresh.Reconcile(ctx, op.ID)
			if via == "recover" {
				// Recover cleans up even when reconcile was skipped; recreate the
				// orphan Reconcile just removed to prove it.
				put(t, filepath.Join(root, pendingName(op.ID, 0)), "a1")
				if err == nil {
					got, err = fresh.Recover(ctx, op.ID, op.Digest)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if want := map[string]string{"reconcile": Unknown, "recover": Recovered}[via]; got.Status != want {
				t.Fatalf("status %s, want %s", got.Status, want)
			}
			if _, err = os.Lstat(filepath.Join(root, pendingName(op.ID, 0))); !isNotExist(err) {
				t.Fatalf("orphaned staging file remains: %v", err)
			}
			for _, name := range decoys {
				content(t, filepath.Join(root, name), "keep")
			}
			content(t, a, "a0")
		})
	}
}

// Reconcile of a plan that never started applying touches nothing.
func TestReconcileReadyRemovesNothing(t *testing.T) {
	e, root := fixture(t)
	a := filepath.Join(root, "a")
	put(t, a, "a0")
	op := prepare(t, e, Change{Action: "replace", Path: a, Content: "a1"})
	planted := filepath.Join(root, pendingName(op.ID, 0))
	put(t, planted, "unrelated")
	if got, err := e.Reconcile(context.Background(), op.ID); err != nil || got.Status != Ready {
		t.Fatalf("%s %v", got.Status, err)
	}
	content(t, planted, "unrelated")
}

// Cleanup never silently skips: a parent whose identity cannot be
// re-established is reported with the path and the staging file name to
// check by hand.
func TestOrphanCleanupReportsSkippedParent(t *testing.T) {
	type crash struct{}
	e, root := fixture(t)
	dir := filepath.Join(root, "conf")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	a := filepath.Join(dir, "a")
	put(t, a, "a0")
	ctx := context.Background()
	op := prepare(t, e, Change{Action: "replace", Path: a, Content: "a1"})
	e.fault = func(stage string, _ int) error {
		if stage == "rechecked" {
			panic(crash{})
		}
		return nil
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = e.Apply(ctx, op.ID, op.Digest)
	}()
	e.fault = nil
	// Someone replaced the directory: the staging file is now elsewhere.
	if err := os.Rename(dir, dir+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := e.Reconcile(ctx, op.ID)
	if got.Status != Unknown {
		t.Fatalf("status %s", got.Status)
	}
	var cleanup *CleanupError
	if !errors.As(err, &cleanup) || len(cleanup.Skipped) != 1 || !strings.Contains(err.Error(), a) || !strings.Contains(err.Error(), pendingName(op.ID, 0)) {
		t.Fatalf("skipped parent not reported: %v", err)
	}
	// A parent that no longer exists holds nothing to clean up.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Reconcile(ctx, op.ID); err != nil {
		t.Fatalf("missing parent reported: %v", err)
	}
}
