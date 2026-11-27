//go:build linux || darwin

// Tests that file_read refuses Unix FIFOs without blocking on open.

package tools

import (
	"context"
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

func TestFileReadRefusesFIFOWithoutBlocking(t *testing.T) {
	f := newReadFixture(t)
	if err := syscall.Mkfifo(filepath.Join(f.work, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := newTool(t, NewFileRead, f.cfg).Run(context.Background(), args(t, map[string]any{"path": "pipe"}))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, safefs.ErrNotRegular) {
			t.Fatalf("err = %v, want ErrNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("file_read blocked on a FIFO")
	}
}
