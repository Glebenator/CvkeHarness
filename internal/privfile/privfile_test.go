// Tests owner-only file creation, replacement, reading and permission checks.

package privfile

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	for _, name := range []string{"key.", "key ", "a:b", "a*", "a?", "a\"b", "a<b", "a>b", "a|b", "a\x01b", "CON", "nul", "Aux.txt", "com1", "LPT9.key", "prn"} {
		if err := checkWin32Name(name); err == nil {
			t.Errorf("checkWin32Name(%q) = nil, want error", name)
		}
	}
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
