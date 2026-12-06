// Provides a temp directory whose ancestors pass the config trust checks, for tests that resolve key files.

package tui

import (
	"os"
	"testing"
)

func privateTempDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	if chainIsPrivate(base) {
		return base
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no private temp home: %v", err)
	}
	base, err = os.MkdirTemp(userHome, ".cvkeharness-tuitest-")
	if err != nil {
		t.Skipf("no private temp home: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if !chainIsPrivate(base) {
		t.Skipf("neither temp nor home has a private ancestor chain")
	}
	return base
}
