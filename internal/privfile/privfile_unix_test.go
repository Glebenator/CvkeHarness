//go:build unix

// Tests cleanup of rejected files and refusal of loose parent directories on Unix.

package privfile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func withUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

func TestOpenCreateNewRemovesRejectedFile(t *testing.T) {
	dir := t.TempDir()
	withUmask(t, 0o277)
	if file, err := Open(filepath.Join(dir, "a"), CreateNew); err == nil {
		file.Close()
		t.Fatal("Open accepted a file created with mode 0400")
	}
	assertOnlyEntries(t, dir)
}

func TestWriteFileRemovesRejectedTemp(t *testing.T) {
	dir := privateDir(t)
	withUmask(t, 0o277)
	err := WriteFile(filepath.Join(dir, "a"), []byte("k1234567"))
	if err == nil || !strings.Contains(err.Error(), "validate private file") {
		t.Fatalf("WriteFile error = %v, want temp file validation failure", err)
	}
	assertOnlyEntries(t, dir)
}

func TestWriteFileRefusesLooseParent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(filepath.Join(dir, "a"), []byte("k1234567")); err == nil {
		t.Fatal("WriteFile accepted a parent directory with mode 0755")
	}
	assertOnlyEntries(t, dir)
}

func TestOpenExclWithoutCreateKeepsExistingFile(t *testing.T) {
	path := filepath.Join(privateDir(t), "a")
	if err := os.WriteFile(path, []byte("k1234567"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if file, err := Open(path, os.O_RDONLY|os.O_EXCL); err == nil {
		file.Close()
		t.Fatal("Open accepted a 0644 file")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("Open removed a file it did not create: %v", err)
	}
}
