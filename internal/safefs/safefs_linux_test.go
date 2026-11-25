package safefs

import (
	"errors"
	"os"
	"testing"
	"time"
)

// Kernel pseudo-files look like single-link regular files (/proc/kmsg even
// blocks a reader when the ring is empty), so they are refused by
// filesystem type at the descriptor boundary, before they are opened.
func TestPseudoFilesystemsRefused(t *testing.T) {
	f := newFixture(t)
	for _, p := range []string{"/proc/self/status", "/proc/kmsg", "/proc/self/environ", "/sys/kernel/mm/transparent_hugepage/enabled"} {
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		done := make(chan error, 1)
		go func() {
			file, err := f.fsys.OpenFile(p)
			if err == nil {
				file.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrPseudoFS) && !errors.Is(err, ErrProtected) {
				t.Errorf("OpenFile(%s) err = %v, want ErrPseudoFS", p, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("OpenFile(%s) blocked", p)
		}
	}
	for _, p := range []string{"/proc", "/proc/self", "/sys", "/sys/fs/cgroup"} {
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		if d, err := f.fsys.OpenDir(p); !errors.Is(err, ErrPseudoFS) {
			if err == nil {
				d.Close()
			}
			t.Errorf("OpenDir(%s) err = %v, want ErrPseudoFS", p, err)
		}
	}
	root, err := f.fsys.OpenDir("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if d, err := root.OpenDir("proc"); !errors.Is(err, ErrPseudoFS) {
		if err == nil {
			d.Close()
		}
		t.Errorf("Dir.OpenDir(proc) err = %v, want ErrPseudoFS", err)
	}
}
