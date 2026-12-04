// Tests owner-only file creation, replacement, reading and permission checks.

package privfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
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
	path := filepath.Join(t.TempDir(), "a")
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
	path := filepath.Join(t.TempDir(), "a")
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
	dir := t.TempDir()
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
