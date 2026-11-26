package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/recovery"
)

// The CLI's request files are decoded as strictly as the agent's
// arguments: a duplicate key in any spelling is refused, never resolved to
// the last value.
func TestRecoveryRequestFileRefusesDuplicateKeys(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "req.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var req recovery.Request
	if err := decodeFile(write(`{"changes":[{"action":"create","path":"/srv/a","content":"x"}]}`), 1<<20, &req); err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	for _, body := range []string{
		`{"changes":[{"action":"create","path":"/srv/a","path":"/etc/passwd","content":"x"}]}`,
		`{"changes":[{"action":"create","path":"/srv/a","Path":"/etc/passwd","content":"x"}]}`,
		`{"service":"a","Service":"b","changes":[]}`,
	} {
		err := decodeFile(write(body), 1<<20, &req)
		if err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("%s: %v", body, err)
		}
	}
	var fleet fleetPrepareFile
	if err := decodeFile(write(`{"operations":[{"host":"a","id":"1","digest":"2","host":"b"}]}`), 1<<20, &fleet); err == nil {
		t.Error("duplicate key in a fleet request accepted")
	}
}
