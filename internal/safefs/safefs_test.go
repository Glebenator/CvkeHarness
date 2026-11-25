package safefs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/glebenator/cvkeharness/internal/protected"
)

// fixture lays out a fake home with a protected ~/.ssh and ~/.cvkeharness and
// an ordinary work tree, all under t.TempDir().
type fixture struct {
	base, home, work string
	fsys             *FS
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	base := t.TempDir()
	f := fixture{base: base, home: filepath.Join(base, "home"), work: filepath.Join(base, "work")}
	write(t, filepath.Join(f.home, ".ssh", "id_ed25519"), "PRIVATE KEY MATERIAL")
	write(t, filepath.Join(f.home, ".cvkeharness", "hmac.key"), "HMAC KEY")
	write(t, filepath.Join(f.work, "notes.txt"), "hello\n")
	set := protected.New(f.home)
	f.fsys = New(Options{Protected: &set})
	return f
}

func write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readAll(t *testing.T, f *File) string {
	t.Helper()
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOpenFileRegular(t *testing.T) {
	f := newFixture(t)
	file, err := f.fsys.OpenFile(filepath.Join(f.work, "notes.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, file); got != "hello\n" {
		t.Fatalf("content %q", got)
	}
}

func TestDirectProtectedDenied(t *testing.T) {
	f := newFixture(t)
	for _, p := range []string{
		filepath.Join(f.home, ".ssh", "id_ed25519"),
		filepath.Join(f.home, ".cvkeharness", "hmac.key"),
		filepath.Join(f.work, "..", "home", ".ssh", "id_ed25519"),
	} {
		if _, err := f.fsys.OpenFile(p); !errors.Is(err, ErrProtected) {
			t.Errorf("OpenFile(%s) err = %v, want ErrProtected", p, err)
		}
	}
	if _, err := f.fsys.OpenDir(filepath.Join(f.home, ".ssh")); !errors.Is(err, ErrProtected) {
		t.Errorf("OpenDir(.ssh) err = %v, want ErrProtected", err)
	}
}

func TestRefusesDirectoryAndRelative(t *testing.T) {
	f := newFixture(t)
	if _, err := f.fsys.OpenFile(f.work); !errors.Is(err, ErrNotRegular) {
		t.Errorf("OpenFile(dir) err = %v, want ErrNotRegular", err)
	}
	if _, err := f.fsys.OpenFile("work/notes.txt"); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("relative path err = %v, want ErrInvalidPath", err)
	}
}

func TestDirWalk(t *testing.T) {
	f := newFixture(t)
	d, err := f.fsys.OpenDir(f.home)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	entries, err := d.ReadDir(-1)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries %v", entries)
	}
	if _, err := d.OpenDir(".ssh"); !errors.Is(err, ErrProtected) {
		t.Errorf("child .ssh err = %v", err)
	}
	if _, err := d.Lstat(".cvkeharness"); !errors.Is(err, ErrProtected) {
		t.Errorf("Lstat child .cvkeharness err = %v", err)
	}
	if _, err := d.OpenFile("../work/notes.txt"); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("multi-component child err = %v", err)
	}
}
