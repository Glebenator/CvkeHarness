// Tests private trusted-directory lifetime enforcement and verified private file writes.

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

func TestTrustedDirOperationsAndCloseLifetime(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}

	td, err := openCheckedTrustedDir(home)
	if err != nil {
		t.Fatalf("openCheckedTrustedDir(home) error = %v", err)
	}

	if err := td.mkdirIn(DirName); err != nil {
		t.Fatalf("mkdirIn(%q) error = %v", DirName, err)
	}
	cfgTD, err := td.openChildDir(DirName)
	if err != nil {
		t.Fatalf("openChildDir(%q) error = %v", DirName, err)
	}
	defer cfgTD.Close()

	if err := os.WriteFile(filepath.Join(home, "plain-file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := td.openChildDir("plain-file"); !errors.Is(err, ErrNotDirectory) {
		t.Fatalf("openChildDir(file) error = %v, want ErrNotDirectory", err)
	}

	if runtime.GOOS != "windows" {
		target := filepath.Join(base, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(home, "link")); err != nil {
			t.Fatal(err)
		}
		if _, err := td.openChildDir("link"); !errors.Is(err, safefs.ErrSymlink) {
			t.Fatalf("openChildDir(symlink) error = %v, want safefs.ErrSymlink", err)
		}

		loose := filepath.Join(home, "loose")
		if err := os.Mkdir(loose, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(loose, 0o770); err != nil {
			t.Fatal(err)
		}
		if _, err := td.openChildDir("loose"); !errors.Is(err, ErrDirWritable) {
			t.Fatalf("openChildDir(0770) error = %v, want ErrDirWritable", err)
		}
		if _, err := openCheckedTrustedDir(loose); !errors.Is(err, ErrDirWritable) {
			t.Fatalf("openCheckedTrustedDir(0770) error = %v, want ErrDirWritable", err)
		}
	}

	if err := td.Close(); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}
	if err := td.Close(); err != nil {
		t.Fatalf("second Close() error = %v, want idempotent nil", err)
	}

	if _, err := td.openChildDir(DirName); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("openChildDir after Close error = %v, want os.ErrClosed", err)
	}
	if _, err := td.openFile("plain-file"); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("openFile after Close error = %v, want os.ErrClosed", err)
	}
	if _, err := td.lstat("plain-file"); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("lstat after Close error = %v, want os.ErrClosed", err)
	}
	if _, err := td.childPath("plain-file"); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("childPath after Close error = %v, want os.ErrClosed", err)
	}
	if _, err := td.statInfo(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("statInfo after Close error = %v, want os.ErrClosed", err)
	}
	if err := td.mkdirIn("after-close"); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("mkdirIn after Close error = %v, want os.ErrClosed", err)
	}
	if err := td.createFileIn("after-close", []byte("sk-123456")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("createFileIn after Close error = %v, want os.ErrClosed", err)
	}
	if f, err := td.createIn("after-close"); !errors.Is(err, os.ErrClosed) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("createIn after Close error = %v, want os.ErrClosed", err)
	}
	if err := td.removeIn("plain-file"); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("removeIn after Close error = %v, want os.ErrClosed", err)
	}
	if err := td.chmod(0o700); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("chmod after Close error = %v, want os.ErrClosed", err)
	}
}

func TestCreatePrivateFileIn(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}

	ref, err := CreatePrivateFileIn(home, []string{DirName, "keys"}, "openai", []byte("sk-test-write-123456"))
	if err != nil {
		t.Fatalf("CreatePrivateFileIn() error = %v", err)
	}
	if _, err := CreatePrivateFileIn(home, []string{DirName, "keys"}, "openai", []byte("sk-test-other-654321")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("CreatePrivateFileIn(existing name) error = %v, want os.ErrExist", err)
	}
	got, err := (&Config{}).SecretResolver().Resolve(context.Background(), ref)
	if err != nil {
		t.Fatalf("Resolve(%q) error = %v", ref, err)
	}
	if got != "sk-test-write-123456" {
		t.Fatal("resolved secret did not match written bytes")
	}

	missing := filepath.Join(t.TempDir(), "missing")
	_, err = CreatePrivateFileIn(missing, []string{DirName, "keys"}, "openai", []byte("sk-test-write-123456"))
	var pwe *PrivateWriteError
	if !errors.As(err, &pwe) || pwe.Depth != 0 || pwe.Op != "open" || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CreatePrivateFileIn(missing) error = %v, want depth=0 op=open ErrNotExist", err)
	}
}
