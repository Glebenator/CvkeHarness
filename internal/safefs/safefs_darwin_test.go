// Tests that macOS pseudo-filesystems such as /dev are refused by safefs.

package safefs

import (
	"errors"
	"testing"
)

func TestPseudoFilesystemsRefused(t *testing.T) {
	f := newFixture(t)
	if d, err := f.fsys.OpenDir("/dev"); !errors.Is(err, ErrPseudoFS) {
		if err == nil {
			d.Close()
		}
		t.Errorf("OpenDir(/dev) err = %v, want ErrPseudoFS", err)
	}
}
