package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestMain treats the system temporary directory (often a shared, sticky
// /tmp) as a trusted root so tests can build private homes beneath it. Every
// directory created below it by a test is still checked, which is what the
// ancestor-trust tests rely on.
func TestMain(m *testing.M) {
	base, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolve temp dir:", err)
		os.Exit(1)
	}
	trustedRoots = []string{filepath.Clean(base)}
	os.Exit(m.Run())
}

// privateDir returns a fresh directory below the trusted temp root.
func privateDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
