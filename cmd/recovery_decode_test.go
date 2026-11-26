package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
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

// The enrol snippet tells the operator what enrolling delegates.
func TestFleetEnrollSnippetExplainsDelegation(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blob []byte
	for _, p := range [][]byte{[]byte("ssh-ed25519"), pub} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(p)))
		blob = append(blob, p...)
	}
	key := filepath.Join(t.TempDir(), "key.pub")
	if err := os.WriteFile(key, []byte("ssh-ed25519 "+base64.StdEncoding.EncodeToString(blob)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, stderr, err := runRecovery(t, "", "fleet", "enroll-snippet", "--from", "10.0.0.5", "--key", key)
	if err != nil || !strings.HasPrefix(out, `restrict,command=`) {
		t.Fatalf("%v %q", err, out)
	}
	for _, want := range []string{"remote.mutations: allow", "needing local approval", "delegates every non-denied change", "outside recovery.roots"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q: %s", want, stderr)
		}
	}
}
