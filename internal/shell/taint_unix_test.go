//go:build unix

// Tests Unix ownership, group-writable, Library/Logs, and untrusted-root taint rules.

package shell

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestThirdPartyWritablePathTaint(t *testing.T) {
	info, err := os.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	for _, tc := range []struct {
		name string
		uid  uint32
		mode fs.FileMode
		want string
	}{
		{"foreign owner", uid + 1, fs.ModeDir | 0o755, "shared"},
		{"group writable directory", uid, fs.ModeDir | 0o775, "shared"},
		{"group writable file", uid, 0o664, "shared"},
		{"root owned system directory", 0, fs.ModeDir | 0o755, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const shared = "/test-content"
			lstat := func(path string) (os.FileInfo, error) {
				if path == shared {
					return taintStat{FileInfo: info, uid: tc.uid, mode: tc.mode}, nil
				}
				return nil, os.ErrNotExist
			}
			path := shared
			if tc.mode.IsDir() {
				path = filepath.Join(shared, "nested", "notes")
			}
			taint := NewPathTainter("", "", nil)
			taint.lstat = lstat
			if got := taint.Kind(path); got != tc.want {
				t.Fatalf("taint = %q, want %q", got, tc.want)
			}
		})
	}
}

type taintStat struct {
	os.FileInfo
	uid  uint32
	mode fs.FileMode
}

func (s taintStat) Sys() any          { return &syscall.Stat_t{Uid: s.uid} }
func (s taintStat) Mode() fs.FileMode { return s.mode }
func (s taintStat) IsDir() bool       { return s.mode.IsDir() }

func TestUserLibraryLogsTaint(t *testing.T) {
	if got := NewPathTainter("darwin", "/Users/example", nil).Kind("/Users/example/Library/Logs/report"); got != TaintLog {
		t.Fatalf("Library/Logs taint = %q", got)
	}
}

func TestUntrustedRootTaintsOriginalAndResolvedPaths(t *testing.T) {
	taint := NewPathTainter("", "", []string{"/repo/vendor"})
	for _, path := range [][]string{
		{"/repo/vendor/README"},
		{"/trusted/README", "/repo/vendor/link"},
	} {
		if got := taint.Kind(path[0], path[1:]...); got != TaintUntrusted {
			t.Errorf("%v taint = %q", path, got)
		}
	}
	if got := taint.Kind("/repo/vendor-old/README"); got == TaintUntrusted {
		t.Errorf("sibling path taint = %q", got)
	}
}
