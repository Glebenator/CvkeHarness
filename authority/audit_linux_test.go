//go:build linux

package authority

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestJournalDatagram(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	socket := filepath.Join(filepath.Dir(store.Path()), "journal.sock")
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	a.journalSocket = socket
	event := AuditEvent{
		Kind:       AuditToolDenied,
		ActionKind: "shell",
		Target:     "local\n_PID=456",
		Decision:   "deny",
		Reason:     "password=pass\x1b[32mword",
	}
	if err := a.Audit(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, _, err := listener.ReadFromUnix(buf)
	if err != nil {
		t.Fatal(err)
	}
	got := string(buf[:n])
	wantFields := []string{
		"SYSLOG_IDENTIFIER=cvkeharness",
		"MESSAGE=tool.denied",
		"CVKE_EVENT_KIND=tool.denied",
		"CVKE_ACTION_KIND=shell",
		"CVKE_TARGET=local _PID=456",
		"CVKE_DECISION=deny",
		"CVKE_REASON=password=REDACTED",
		"CVKE_EVENT_TIME=" + testTime.Format(time.RFC3339Nano),
	}
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != len(wantFields) || !strings.HasSuffix(got, "\n") {
		t.Fatalf("unexpected journal datagram: %q", got)
	}
	for _, field := range wantFields {
		if !strings.Contains("\n"+got, "\n"+field+"\n") {
			t.Errorf("journal datagram missing field %q: %q", field, got)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(store.Path()), auditFile)); !os.IsNotExist(err) {
		t.Errorf("fallback file unexpectedly present (stat err %v)", err)
	}
}

func TestHardenProcess(t *testing.T) {
	// PR_SET_DUMPABLE changes process-wide state, so run in a child test binary.
	const child = "CVKE_AUTHORITY_HARDEN_TEST_CHILD"
	if os.Getenv(child) == "1" {
		if err := HardenProcess(); err != nil {
			t.Fatal(err)
		}
		got, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		if err != nil || got != 0 {
			t.Fatalf("PR_GET_DUMPABLE = %d, %v, want 0, nil", got, err)
		}
		return
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-test.run=^TestHardenProcess$")
	cmd.Env = append(os.Environ(), child+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("hardening test subprocess: %v: %s", err, out)
	}
}
