//go:build windows

// Tests rejection of a private file with a world-readable Windows access control list.

package privfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestOpenRejectsWorldReadableDACL(t *testing.T) {
	path := filepath.Join(privateDir(t), "a")
	if err := WriteFile(path, []byte("k1234567")); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;OW)(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.Open(path)
	if err != nil {
		t.Fatalf("open Windows fixture: %v", err)
	}
	fixture.Close()
	if file, err := Open(path, os.O_RDONLY); err == nil {
		file.Close()
		t.Fatal("accepted a file with an everyone-read ACE")
	}
}

func TestWriteFileRefusesJunctionParent(t *testing.T) {
	dir := privateDir(t)
	target := privateDir(t)
	link := filepath.Join(dir, "keys")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("junction creation unavailable: %v: %s", err, out)
	}
	if err := WriteFile(filepath.Join(link, "a"), []byte("k1234567")); err == nil {
		t.Fatal("WriteFile wrote through a junction parent")
	}
	assertOnlyEntries(t, target)
}

func TestWriteFileRejectsWin32AliasNames(t *testing.T) {
	dir := privateDir(t)
	for _, name := range []string{"key.", "key ", "key:stream", "NUL"} {
		if err := WriteFile(dir+string(filepath.Separator)+name, []byte("k1234567")); err == nil {
			t.Errorf("WriteFile(%q) succeeded", name)
		}
	}
	assertOnlyEntries(t, dir)
}
