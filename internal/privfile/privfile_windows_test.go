//go:build windows

// Tests Windows access control, junction parent and file name checks for private files.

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
	for _, name := range []string{"key.", "key ", "key:stream", "NUL", "COM\u00b9", "LPT\u00b2", "CONIN$", "CONOUT$"} {
		if err := WriteFile(dir+string(filepath.Separator)+name, []byte("k1234567")); err == nil {
			t.Errorf("WriteFile(%q) succeeded", name)
		}
	}
	assertOnlyEntries(t, dir)
}

func TestCheckFileNameRejectsDeviceNames(t *testing.T) {
	for _, name := range []string{"openrouter", "key.txt", "console", "conin", "CONOUT", "com0", "COM10", "LPT\u00b9x"} {
		if err := checkFileName(name); err != nil {
			t.Errorf("checkFileName(%q) = %v, want nil", name, err)
		}
	}
	for _, name := range []string{"CON", "nul", "prn", "Aux", "COM1", "lpt9", "COM\u00b9", "com\u00b2", "LPT\u00b3", "CONIN$", "conout$", "key.", "a:b"} {
		if err := checkFileName(name); err == nil {
			t.Errorf("checkFileName(%q) = nil, want error", name)
		}
	}
}

func TestWriteFileFollowsWindowsForDeviceNamesWithExtension(t *testing.T) {
	dir := privateDir(t)
	var written []string
	for _, name := range []string{"COM1.key", "CON.txt", "CONIN$.key", "nul.key"} {
		path := dir + string(filepath.Separator) + name
		err := WriteFile(path, []byte("k1234567"))
		if reserved := !filepath.IsLocal(name); reserved != (err != nil) {
			t.Errorf("WriteFile(%q) = %v, want rejection %v", name, err, reserved)
			continue
		}
		if err != nil {
			continue
		}
		written = append(written, name)
		if data, err := ReadFile(path, 64); err != nil || string(data) != "k1234567" {
			t.Errorf("ReadFile(%q) = (%q, %v)", name, data, err)
		}
	}
	assertOnlyEntries(t, dir, written...)
}
