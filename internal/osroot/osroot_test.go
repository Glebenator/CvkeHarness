// Tests that osroot cleans home and temp directory paths and rejects relative home paths.

package osroot

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestRootsAreCleaned(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("HOME is not the home directory on Windows")
	}
	t.Setenv("HOME", "/home//op/")
	if home, err := Home(); err != nil || home != "/home/op" {
		t.Fatalf("Home() = %q, %v", home, err)
	}
	t.Setenv("HOME", "relative/home")
	if _, err := Home(); err == nil {
		t.Fatal("a relative home was accepted")
	}
	t.Setenv("TMPDIR", "/tmp//x/")
	if got := TempDir(); got != filepath.Clean("/tmp/x") {
		t.Fatalf("TempDir() = %q", got)
	}
}
