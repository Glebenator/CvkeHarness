//go:build darwin

// Tests rejection of a private file with a macOS access control list.

package privfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestOpenRejectsDarwinACL(t *testing.T) {
	path := filepath.Join(privateDir(t), "a")
	if err := WriteFile(path, []byte("k1234567")); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/bin/chmod", "+a", "everyone allow read", path).CombinedOutput(); err != nil {
		t.Fatalf("add test ACL: %v: %s", err, out)
	}
	if file, err := Open(path, os.O_RDONLY); err == nil {
		file.Close()
		t.Fatal("accepted a file with an everyone-read ACL and 0600 mode")
	}
}
