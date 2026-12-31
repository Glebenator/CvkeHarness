//go:build unix

// Tests that concurrent crontab writers serialize the state check and install.

package systemcron

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCrontabWritersSerializeRecheckAndInstall(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "crontab")
	started, release := filepath.Join(dir, "started"), filepath.Join(dir, "release")
	if err := os.WriteFile(store, []byte("# original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := filepath.Join(dir, "fake-crontab")
	script := fmt.Sprintf(`#!/bin/sh
case "$1" in
  -l) /bin/cat %[1]q ;;
  -) if [ ! -f %[2]q ]; then
       : > %[2]q
       while [ ! -f %[3]q ]; do /bin/sleep 0.02; done
     fi
     /bin/cat > %[1]q ;;
  *) exit 2 ;;
esac
`, store, started, release)
	if err := os.WriteFile(cmd, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Binary: cmd, StateDir: filepath.Join(dir, "state")}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	first, err := a.PrepareAdd(ctx, "first", "@daily", "echo first")
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.PrepareAdd(ctx, "second", "@daily", "echo second")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Apply(ctx, first) }()
	defer func() {
		cancel()
		<-done
	}()
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("first install did not start")
		case <-time.After(20 * time.Millisecond):
		}
	}
	waiting, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	err = b.Apply(waiting, second)
	stop()
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "lock crontab writer") {
		t.Fatalf("second writer reached the crontab during install: %v", err)
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		done <- err
		t.Fatal(err)
	}
	done <- nil
	if err := b.Apply(ctx, second); !errors.Is(err, ErrCrontabChanged) {
		t.Fatalf("stale second plan returned %v", err)
	}
	after, err := os.ReadFile(store)
	if err != nil || !strings.Contains(string(after), "echo first") || strings.Contains(string(after), "echo second") {
		t.Fatalf("installed crontab = %q, %v", after, err)
	}
}
