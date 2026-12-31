//go:build unix

// Tests that glob traversal on Unix refuses FIFOs without blocking.

package shell

import (
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestGlobDoesNotOpenOrBlockOnFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := unix.Mkfifo(filepath.Join(dir, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := glob(dir, "fifo/*")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("non-directory glob prefix accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("glob blocked opening a FIFO")
	}
}
