//go:build darwin

// Tests rejection of a signing key with a macOS access control list.

package authority

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestKeyRejectsDarwinACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), keyFile)
	if _, err := loadOrCreateKey(path); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/bin/chmod", "+a", "everyone allow read", path).CombinedOutput(); err != nil {
		t.Fatalf("add test ACL: %v: %s", err, out)
	}
	if _, err := loadOrCreateKey(path); err == nil {
		t.Fatal("accepted a key with an everyone-read ACL and 0600 mode")
	}
}
