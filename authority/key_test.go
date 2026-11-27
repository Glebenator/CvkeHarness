// Tests concurrent signing key creation, file validation, and temporary file cleanup.

package authority

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConcurrentKeyCreation(t *testing.T) {
	path := filepath.Join(t.TempDir(), keyFile)
	const count = 10
	start := make(chan struct{})
	keys := make(chan [32]byte, count)
	var workers sync.WaitGroup
	for range count {
		workers.Go(func() {
			<-start
			key, err := loadOrCreateKey(path)
			if err != nil {
				t.Error(err)
				return
			}
			keys <- key
		})
	}
	close(start)
	workers.Wait()
	close(keys)
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for key := range keys {
		if !bytes.Equal(key[:], onDisk) {
			t.Fatal("processes must agree on the published key")
		}
	}
	if len(onDisk) != 32 {
		t.Errorf("key size = %d, want 32", len(onDisk))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %o, want 0600", info.Mode().Perm())
	}
}

func TestReloadRejectsUnsafeKey(t *testing.T) {
	tests := []struct {
		name   string
		damage func(t *testing.T, path string)
	}{
		{"short", func(t *testing.T, path string) {
			if err := os.Truncate(path, 31); err != nil {
				t.Fatal(err)
			}
		}},
		{"long", func(t *testing.T, path string) {
			if err := os.Truncate(path, 33); err != nil {
				t.Fatal(err)
			}
		}},
		{"group readable", func(t *testing.T, path string) {
			if runtime.GOOS == "windows" {
				t.Skip("POSIX mode permissions")
			}
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{"world readable", func(t *testing.T, path string) {
			if runtime.GOOS == "windows" {
				t.Skip("POSIX mode permissions")
			}
			if err := os.Chmod(path, 0o604); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink", func(t *testing.T, path string) {
			if err := os.Rename(path, path+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".real", path); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("symlink creation unavailable: %v", err)
				}
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := testStore(t)
			a := testAuthority(t, store, Options{})
			tt.damage(t, filepath.Join(filepath.Dir(store.Path()), keyFile))
			if _, err := New(context.Background(), store, Options{Policy: a.Policy()}); err == nil {
				t.Fatal("accepted unsafe key")
			}
		})
	}
}

func TestNewRemovesStaleKeyTemps(t *testing.T) {
	store := testStore(t)
	dir := filepath.Dir(store.Path())
	stale := filepath.Join(dir, keyFile+"."+strings.Repeat("a", 32))
	fresh := filepath.Join(dir, keyFile+"."+strings.Repeat("b", 32))
	unrelated := filepath.Join(dir, keyFile+".backup")
	for _, path := range []string{stale, fresh, unrelated} {
		if err := os.WriteFile(path, make([]byte, 32), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * staleKeyTempAge)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	testAuthority(t, store, Options{})
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Errorf("stale key temp still present (err %v)", err)
	}
	for _, path := range []string{fresh, unrelated} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("%s removed: %v", filepath.Base(path), err)
		}
	}
}
