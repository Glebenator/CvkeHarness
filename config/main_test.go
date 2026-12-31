// Sets the trusted temporary root and supplies test directories for config fixtures.

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMain(m *testing.M) {
	base, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolve temp dir:", err)
		os.Exit(1)
	}
	trustedRoots = []string{filepath.Clean(base)}
	os.Exit(m.Run())
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
