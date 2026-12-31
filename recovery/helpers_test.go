// Provides test helpers for opening temporary state stores and recovery journals.

package recovery

import (
	"testing"

	"github.com/glebenator/cvkeharness/state"
)

func openStore(t *testing.T, path string) *state.Store {
	t.Helper()
	s, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func openJournal(t *testing.T, path string) *journal {
	t.Helper()
	j, err := newJournal(t.Context(), openStore(t, path))
	if err != nil {
		t.Fatal(err)
	}
	return j
}
