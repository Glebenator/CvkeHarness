//go:build windows

// Tests Windows access control, junction, file name and directory inheritance checks for private files.

package privfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

func TestOpenRejectsWorldReadableDACL(t *testing.T) {
	path := filepath.Join(privateDir(t), "a")
	writePrivate(t, path, "k1234567")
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

func TestCreateFileInRefusesJunctionDir(t *testing.T) {
	dir := privateDir(t)
	target := privateDir(t)
	link := filepath.Join(dir, "keys")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("junction creation unavailable: %v: %s", err, out)
	}
	fsys, err := safefs.New(safefs.Options{Unguarded: true})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := fsys.OpenDir(link); err == nil {
		defer d.Close()
		if err := CreateFileIn(d, "a", []byte("k1234567")); err == nil {
			t.Fatal("CreateFileIn wrote through a junction")
		}
	}
	assertOnlyEntries(t, target)
}

func TestCreateFileInRejectsWin32AliasNames(t *testing.T) {
	dir := privateDir(t)
	d := openSafeDir(t, dir)
	defer d.Close()
	for _, name := range []string{"key.", "key ", "key:stream", "NUL", "COM\u00b9", "LPT\u00b2", "CONIN$", "CONOUT$"} {
		if err := CreateFileIn(d, name, []byte("k1234567")); err == nil {
			t.Errorf("CreateFileIn(%q) succeeded", name)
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

func TestCreateFileInFollowsWindowsForDeviceNamesWithExtension(t *testing.T) {
	dir := privateDir(t)
	d := openSafeDir(t, dir)
	defer d.Close()
	var written []string
	for _, name := range []string{"COM1.key", "CON.txt", "CONIN$.key", "nul.key"} {
		err := CreateFileIn(d, name, []byte("k1234567"))
		if reserved := !filepath.IsLocal(name); reserved != (err != nil) {
			t.Errorf("CreateFileIn(%q) = %v, want rejection %v", name, err, reserved)
			continue
		}
		if err != nil {
			continue
		}
		written = append(written, name)
		if data, err := ReadFile(dir+string(filepath.Separator)+name, 64); err != nil || string(data) != "k1234567" {
			t.Errorf("ReadFile(%q) = (%q, %v)", name, data, err)
		}
	}
	assertOnlyEntries(t, dir, written...)
}

func TestMkdirInGivesChildrenOwnerOnlyInheritance(t *testing.T) {
	dir := privateDir(t)
	d := openSafeDir(t, dir)
	defer d.Close()
	if err := MkdirIn(d, "keys"); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(filepath.Join(dir, "keys"), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if dacl == nil || dacl.AceCount != 1 || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("keys dir DACL = %v (protected %v), want one protected ACE", dacl, control&windows.SE_DACL_PROTECTED != 0)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	if want := uint8(windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE); ace.Header.AceFlags&want != want {
		t.Fatalf("keys dir ACE flags = %#x, want object and container inheritance", ace.Header.AceFlags)
	}
}
