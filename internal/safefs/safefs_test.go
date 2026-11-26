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
	fsys, err := New(Options{Protected: &set})
	if err != nil {
		t.Fatal(err)
	}
	f.fsys = fsys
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

// A nil deny list must never mean "no protection" by accident: New refuses
// it, and only the explicitly named Unguarded option turns checks off.
func TestNewRequiresGuard(t *testing.T) {
	if _, err := New(Options{}); !errors.Is(err, ErrNoGuard) {
		t.Fatalf("New(Options{}) err = %v, want ErrNoGuard", err)
	}
	set := protected.New(t.TempDir())
	if _, err := New(Options{Protected: &set, Unguarded: true}); err == nil {
		t.Fatal("Protected and Unguarded together accepted")
	}
	f := newFixture(t)
	open, err := New(Options{Unguarded: true})
	if err != nil {
		t.Fatal(err)
	}
	file, err := open.OpenFile(filepath.Join(f.home, ".ssh", "id_ed25519"))
	if err != nil {
		t.Fatalf("explicitly unguarded FS refused: %v", err)
	}
	file.Close()
	if (&FS{}).Guarded() || !f.fsys.Guarded() || open.Guarded() {
		t.Error("Guarded() misreports")
	}
	// The zero FS (no constructor) refuses instead of reading unchecked.
	if _, err := (&FS{}).OpenFile(filepath.Join(f.work, "notes.txt")); !errors.Is(err, ErrNoGuard) {
		t.Errorf("zero FS err = %v, want ErrNoGuard", err)
	}
}

func TestGlobCharactersInHomeStayLiteral(t *testing.T) {
	home := filepath.Join(t.TempDir(), "team[ops]")
	store := filepath.Join(home, ".ssh")
	target := filepath.Join(store, "x")
	write(t, target, "fixture")
	set := protected.New(home)
	fsys, err := New(Options{Protected: &set})
	if err != nil {
		t.Fatal(err)
	}
	if f, err := fsys.OpenFile(target); !errors.Is(err, ErrProtected) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("OpenFile(%q) = %v, want ErrProtected", target, err)
	}
	g, err := fsys.newGuard()
	if err != nil {
		t.Fatal(err)
	}
	id, ok := statID(store)
	if !ok {
		t.Fatal("cannot stat protected fixture")
	}
	if err := g.checkID(id, filepath.Join(home, "alias")); !errors.Is(err, ErrProtected) {
		t.Errorf("guard lost the literal entry's identity: %v", err)
	}
}
