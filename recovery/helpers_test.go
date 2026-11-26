package recovery

import (
	"testing"

	"github.com/glebenator/cvkeharness/state"
)

// openStore opens a v2 state database in a test-owned temporary directory;
// tests never touch the operator's ~/.cvkeharness.
func openStore(t *testing.T, path string) *state.Store {
	t.Helper()
	s, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// openJournal opens a migrated recovery journal on a fresh store.
func openJournal(t *testing.T, path string) *journal {
	t.Helper()
	j, err := newJournal(t.Context(), openStore(t, path))
	if err != nil {
		t.Fatal(err)
	}
	return j
}
