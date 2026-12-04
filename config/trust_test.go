// Tests exported trusted-directory opening and handle-relative child verification.

package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

func TestOpenTrustedDirAndOpenChildDir(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}

	td, err := OpenTrustedDir(home)
	if err != nil {
		t.Fatalf("OpenTrustedDir(home) error = %v", err)
	}
	defer td.Close()

	cfgPath := filepath.Join(home, DirName)
	if err := os.Mkdir(cfgPath, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgTD, err := td.OpenChildDir(DirName)
	if err != nil {
		t.Fatalf("OpenChildDir(%q) error = %v", DirName, err)
	}
	defer cfgTD.Close()

	if err := os.WriteFile(filepath.Join(home, "plain-file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := td.OpenChildDir("plain-file"); !errors.Is(err, ErrNotDirectory) {
		t.Fatalf("OpenChildDir(file) error = %v, want ErrNotDirectory", err)
	}

	if runtime.GOOS != "windows" {
		target := filepath.Join(base, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(home, "link")); err != nil {
			t.Fatal(err)
		}
		if _, err := td.OpenChildDir("link"); !errors.Is(err, safefs.ErrSymlink) {
			t.Fatalf("OpenChildDir(symlink) error = %v, want safefs.ErrSymlink", err)
		}

		loose := filepath.Join(home, "loose")
		if err := os.Mkdir(loose, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(loose, 0o770); err != nil {
			t.Fatal(err)
		}
		if _, err := td.OpenChildDir("loose"); !errors.Is(err, ErrDirWritable) {
			t.Fatalf("OpenChildDir(0770) error = %v, want ErrDirWritable", err)
		}
		if _, err := OpenTrustedDir(loose); !errors.Is(err, ErrDirWritable) {
			t.Fatalf("OpenTrustedDir(0770) error = %v, want ErrDirWritable", err)
		}
	}
}
