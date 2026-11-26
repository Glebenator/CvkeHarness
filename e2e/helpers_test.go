//go:build e2e && !windows

// Package e2e_test drives the compiled cvkeharness binary. Every suite here
// is behind the e2e build tag (and the Docker/VM suites behind their own
// tags), so plain "go test ./..." never builds or runs it. See README.md.
package e2e_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// repositoryRoot is the module root, derived from this file's location.
var repositoryRoot = func() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		panic("e2e: resolve test file path")
	}
	return filepath.Dir(filepath.Dir(file))
}()

// envWith returns base with overrides replacing (or adding) variables.
func envWith(base []string, overrides map[string]string) []string {
	result := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		key := entry
		if index := strings.IndexByte(entry, '='); index >= 0 {
			key = entry[:index]
		}
		if _, replaced := overrides[key]; !replaced {
			result = append(result, entry)
		}
	}
	for key, value := range overrides {
		result = append(result, key+"="+value)
	}
	return result
}

// buildBinary compiles the cvkeharness executable for goos (the host when
// empty) into a test temporary directory.
func buildBinary(t *testing.T, goos string, tags ...string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "cvkeharness")
	args := []string{"build"}
	if len(tags) > 0 {
		args = append(args, "-tags="+strings.Join(tags, ","))
	}
	build := exec.Command("go", append(args, "-o", out, ".")...)
	build.Dir = repositoryRoot
	env := map[string]string{"CGO_ENABLED": "0"}
	if goos != "" {
		env["GOOS"], env["GOARCH"] = goos, runtime.GOARCH
	}
	build.Env = envWith(os.Environ(), env)
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s binary: %v\n%s", goos, err, b)
	}
	return out
}
