package tools

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

// I2: procfs and sysfs files report as single-link regular files; reading
// /proc/kmsg blocks while the kernel ring is empty. They are refused by
// filesystem type with a pointer to the right tools.
func TestFileReadRefusesKernelPseudoFiles(t *testing.T) {
	f := newReadFixture(t)
	tool := newTool(t, NewFileRead, f.cfg)
	for _, p := range []string{"/proc/kmsg", "/proc/self/status", "/proc/version", "/sys/kernel/mm/transparent_hugepage/enabled"} {
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		done := make(chan error, 1)
		go func() {
			_, err := tool.Run(context.Background(), args(t, map[string]any{"path": p}))
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, safefs.ErrPseudoFS) || !strings.Contains(err.Error(), "log_inspect/service_inspect or the shell") {
				t.Errorf("%s: err = %v", p, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("file_read %s blocked", p)
		}
	}
	if _, err := newTool(t, NewFileSearch, f.cfg).Run(context.Background(), args(t, map[string]any{"root": "/proc", "pattern": "x"})); !errors.Is(err, safefs.ErrPseudoFS) {
		t.Errorf("search /proc err = %v", err)
	}
	res := runSearch(t, f.cfg, map[string]any{"root": "/", "pattern": "x", "glob": "no-such-file-*", "max_depth": 1})
	if !strings.Contains(res.Output, "kernel pseudo-filesystem") {
		t.Errorf("search / did not skip pseudo-filesystems:\n%s", res.Output)
	}
}
