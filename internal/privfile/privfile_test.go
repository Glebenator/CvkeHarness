// Tests owner-only file creation, replacement, reading and permission checks.

package privfile

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

func TestWriteFileCreatesOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "a")
	if err := WriteFile(path, []byte("k1234567")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("file mode = %o, want 600", got)
		}
		dirInfo, err := os.Stat(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		if got := dirInfo.Mode().Perm(); got != 0o700 {
			t.Fatalf("dir mode = %o, want 700", got)
		}
	}
	data, err := ReadFile(path, 64)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "k1234567" {
		t.Fatalf("ReadFile = %q, want %q", data, "k1234567")
	}
}

func TestWriteFileReplacesExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "a")
	if err := WriteFile(path, []byte("first-value")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("second")); err != nil {
		t.Fatal(err)
	}
	data, err := ReadFile(path, 64)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "second" {
		t.Fatalf("ReadFile = %q, want %q", data, "second")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("dir has %d entries, want only the target file", len(entries))
	}
}

func TestReadFileRejectsOversized(t *testing.T) {
	path := filepath.Join(privateDir(t), "a")
	if err := WriteFile(path, []byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path, 9); err == nil {
		t.Fatal("ReadFile accepted a file larger than the limit")
	}
	if data, err := ReadFile(path, 10); err != nil || string(data) != "0123456789" {
		t.Fatalf("ReadFile at the limit = (%q, %v)", data, err)
	}
}

func TestOpenRejectsGroupReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	path := filepath.Join(privateDir(t), "a")
	if err := WriteFile(path, []byte("k1234567")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if file, err := Open(path, os.O_RDONLY); err == nil {
		file.Close()
		t.Fatal("Open accepted a group-readable file")
	}
}

func TestOpenRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on Windows")
	}
	dir := privateDir(t)
	target := filepath.Join(dir, "target")
	if err := WriteFile(target, []byte("k1234567")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if file, err := Open(link, os.O_RDONLY); err == nil {
		file.Close()
		t.Fatal("Open followed a symlink")
	}
}

func TestReadFileMaxLimit(t *testing.T) {
	path := filepath.Join(privateDir(t), "a")
	if err := WriteFile(path, []byte("k1234567")); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadFile(path, math.MaxInt); err != nil || string(data) != "k1234567" {
		t.Fatalf("ReadFile(MaxInt) = (%q, %v)", data, err)
	}
}

func TestWriteFileCleansUpAfterRenameFailure(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "a")
	if err := os.MkdirAll(filepath.Join(path, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("k1234567")); err == nil || !strings.Contains(err.Error(), "rename") {
		t.Fatalf("WriteFile error = %v, want rename failure", err)
	}
	assertOnlyEntries(t, dir, "a")
}

func TestWriteFileRefusesSymlinkedParent(t *testing.T) {
	dir := privateDir(t)
	target := privateDir(t)
	if err := os.Symlink(target, filepath.Join(dir, "keys")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if err := WriteFile(filepath.Join(dir, "keys", "a"), []byte("k1234567")); err == nil {
		t.Fatal("WriteFile wrote through a symlinked parent")
	}
	assertOnlyEntries(t, target)
}

func TestWriteFileRejectsNonFileName(t *testing.T) {
	dir := privateDir(t)
	sub := filepath.Join(dir, "a")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	for _, path := range []string{sub + sep, sub + "/", sub + sep + ".", sub + sep + "..", ""} {
		if err := WriteFile(path, []byte("k1234567")); err == nil {
			t.Errorf("WriteFile(%q) succeeded", path)
		}
	}
	assertOnlyEntries(t, sub)
	assertOnlyEntries(t, dir, "a")
}

func TestCheckWin32Name(t *testing.T) {
	for _, name := range []string{"openrouter", "key.txt", "a", "conn-1", "console", "nullable.key", "com0"} {
		if err := checkWin32Name(name); err != nil {
			t.Errorf("checkWin32Name(%q) = %v, want nil", name, err)
		}
	}
	for _, name := range []string{"key.", "key ", "a:b", "a*", "a?", "a\"b", "a<b", "a>b", "a|b", "a\x01b", "a/b", "a\\b"} {
		if err := checkWin32Name(name); err == nil {
			t.Errorf("checkWin32Name(%q) = nil, want error", name)
		}
	}
}

func TestCreateInCreatesOwnerOnlyAndRejectsCollision(t *testing.T) {
	dir := privateDir(t)
	d := openSafeDir(t, dir)
	defer d.Close()

	f, err := CreateIn(d, "backup")
	if err != nil {
		t.Fatalf("CreateIn() error = %v", err)
	}
	if _, err := f.Write([]byte("old-config")); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, "backup")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("file mode = %04o, want 0600", got)
		}
	}
	data, err := ReadFile(path, 64)
	if err != nil || string(data) != "old-config" {
		t.Fatalf("ReadFile() = (%q, %v), want (%q, nil)", data, err, "old-config")
	}

	if dup, err := CreateIn(d, "backup"); !errors.Is(err, os.ErrExist) {
		if dup != nil {
			dup.Close()
		}
		t.Fatalf("CreateIn(collision) error = %v, want os.ErrExist", err)
	}
	data, err = ReadFile(path, 64)
	if err != nil || string(data) != "old-config" {
		t.Fatalf("backup changed after collision: (%q, %v)", data, err)
	}

	if f, err := CreateIn(nil, "a"); err == nil {
		f.Close()
		t.Fatal("CreateIn(nil, ...) succeeded")
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "../a", "/a", "a\x00b"} {
		if f, err := CreateIn(d, bad); err == nil {
			f.Close()
			t.Errorf("CreateIn(dir, %q) succeeded", bad)
		}
	}
	assertOnlyEntries(t, dir, "backup")

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if f, err := CreateIn(d, "after-close"); !errors.Is(err, os.ErrClosed) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("CreateIn(closed) error = %v, want os.ErrClosed", err)
	}
}

func TestRemoveInRemovesFile(t *testing.T) {
	dir := privateDir(t)
	d := openSafeDir(t, dir)
	defer d.Close()

	f, err := CreateIn(d, "backup")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if err := RemoveIn(d, "backup"); err != nil {
		t.Fatalf("RemoveIn() error = %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "backup")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Lstat after RemoveIn error = %v, want os.ErrNotExist", err)
	}
	if err := RemoveIn(d, "backup"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("second RemoveIn() error = %v, want os.ErrNotExist", err)
	}
	if err := RemoveIn(nil, "a"); err == nil {
		t.Fatal("RemoveIn(nil, ...) succeeded")
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "../a", "/a", "a\x00b"} {
		if err := RemoveIn(d, bad); err == nil {
			t.Errorf("RemoveIn(dir, %q) succeeded", bad)
		}
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := RemoveIn(d, "after-close"); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("RemoveIn(closed) error = %v, want os.ErrClosed", err)
	}
}

func TestWriteFileInCreatesReplacesAndCleansUp(t *testing.T) {
	dir := privateDir(t)
	d := openSafeDir(t, dir)
	defer d.Close()

	if err := WriteFileIn(d, "openai", []byte("first-key")); err != nil {
		t.Fatalf("WriteFileIn(first) error = %v", err)
	}
	path := filepath.Join(dir, "openai")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("file mode = %04o, want 0600", got)
		}
	}
	data, err := ReadFile(path, 64)
	if err != nil || string(data) != "first-key" {
		t.Fatalf("ReadFile(first) = (%q, %v), want (%q, nil)", data, err, "first-key")
	}

	if err := WriteFileIn(d, "openai", []byte("second-key")); err != nil {
		t.Fatalf("WriteFileIn(second) error = %v", err)
	}
	data, err = ReadFile(path, 64)
	if err != nil || string(data) != "second-key" {
		t.Fatalf("ReadFile(second) = (%q, %v), want (%q, nil)", data, err, "second-key")
	}
	assertOnlyEntries(t, dir, "openai")

	blocked := filepath.Join(dir, "blocked")
	if err := os.MkdirAll(filepath.Join(blocked, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileIn(d, "blocked", []byte("k1234567")); err == nil || !strings.Contains(err.Error(), "rename") {
		t.Fatalf("WriteFileIn(blocked) error = %v, want rename failure", err)
	}
	assertOnlyEntries(t, dir, "blocked", "openai")

	if err := WriteFileIn(nil, "a", []byte("k1234567")); err == nil {
		t.Fatal("WriteFileIn(nil, ...) succeeded")
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "../a", "/a", "a\x00b"} {
		if err := WriteFileIn(d, bad, []byte("k1234567")); err == nil {
			t.Errorf("WriteFileIn(dir, %q) succeeded", bad)
		}
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileIn(d, "after-close", []byte("k1234567")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("WriteFileIn(closed) error = %v, want os.ErrClosed", err)
	}
}

func TestMkdirInCreatesPrivateDir(t *testing.T) {
	dir := privateDir(t)
	d := openSafeDir(t, dir)
	defer d.Close()

	if err := MkdirIn(d, "keys"); err != nil {
		t.Fatalf("MkdirIn() error = %v", err)
	}
	subPath := filepath.Join(dir, "keys")
	info, err := os.Lstat(subPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatalf("%q is not a directory", subPath)
	}
	if runtime.GOOS != "windows" {
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("dir mode = %04o, want 0700", got)
		}
	}
	if err := MkdirIn(d, "keys"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second MkdirIn() error = %v, want os.ErrExist", err)
	}
	if err := MkdirIn(nil, "a"); err == nil {
		t.Fatal("MkdirIn(nil, ...) succeeded")
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "../a", "/a", "a\x00b"} {
		if err := MkdirIn(d, bad); err == nil {
			t.Errorf("MkdirIn(dir, %q) succeeded", bad)
		}
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := MkdirIn(d, "after-close"); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("MkdirIn(closed) error = %v, want os.ErrClosed", err)
	}
}

func openSafeDir(t *testing.T, dir string) *safefs.Dir {
	t.Helper()
	fsys, err := safefs.New(safefs.Options{Unguarded: true})
	if err != nil {
		t.Fatal(err)
	}
	d, err := fsys.OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func assertOnlyEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	if len(got) != len(want) {
		t.Fatalf("%s has entries %q, want %q", dir, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s has entries %q, want %q", dir, got, want)
		}
	}
}

func TestCreateFileInNeverReplaces(t *testing.T) {
	dir := privateDir(t)
	d := openSafeDir(t, dir)
	defer d.Close()

	if err := CreateFileIn(d, "openai", []byte("first-key")); err != nil {
		t.Fatalf("CreateFileIn(first) error = %v", err)
	}
	if err := CreateFileIn(d, "openai", []byte("second-key")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("CreateFileIn(existing) error = %v, want os.ErrExist", err)
	}
	data, err := ReadFile(filepath.Join(dir, "openai"), 64)
	if err != nil || string(data) != "first-key" {
		t.Fatalf("ReadFile() = (%q, %v), want the first key untouched", data, err)
	}
	assertOnlyEntries(t, dir, "openai")
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "../a", "/a", "a\x00b"} {
		if err := CreateFileIn(d, bad, []byte("k1234567")); err == nil {
			t.Errorf("CreateFileIn(dir, %q) succeeded", bad)
		}
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := CreateFileIn(d, "after-close", []byte("k1234567")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("CreateFileIn(closed) error = %v, want os.ErrClosed", err)
	}
}
