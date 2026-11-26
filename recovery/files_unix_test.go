//go:build linux || darwin

package recovery

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

// A partial file writeAt cannot unlink is reported with the write error,
// never dropped.
func TestWriteAtReportsFailedUnlink(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a chown that fails")
	}
	_, root := fixture(t)
	d, err := openDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	saved := unlinkAt
	unlinkAt = func(int, string, int) error { return syscall.EACCES }
	defer func() { unlinkAt = saved }()
	// Owned by root: the chown after writing fails, so writeAt unlinks.
	err = writeAt(d, "partial", []byte("x"), Fingerprint{Exists: true, UID: 0, GID: 0, Mode: 0o600})
	if err == nil || !strings.Contains(err.Error(), "remove partial file partial") {
		t.Fatalf("failed unlink not reported: %v", err)
	}
}
