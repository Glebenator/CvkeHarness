//go:build e2e && !windows

package e2e_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/recovery"
	"gopkg.in/yaml.v3"
)

// The compiled binary prepares, applies and restores a temporary fixture
// through the model-independent recovery CLI. No connection or model is
// configured, and HOME is a temporary directory: the operator's real
// ~/.cvkeharness is never read or written.
//
// v1 drove the apply half through the Console after a model tool call; the
// v2 agent run does not register recovery_manage yet (see the S2-01 report),
// so this journey covers the CLI confirmation and offline restore.
func TestRecoveryCLIJourneyWithoutModel(t *testing.T) {
	binary := buildBinary(t, "")
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(target, "config")
	if err := os.WriteFile(path, []byte("original"), 0o640); err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(home, config.DirName)
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Recovery = &recovery.Config{Roots: []string{target}}
	b, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, config.FileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	cli := func(stdin string, args ...string) (string, error) {
		t.Helper()
		c := exec.Command(binary, append([]string{"recovery"}, args...)...)
		c.Env = envWith(os.Environ(), map[string]string{"HOME": home, "NO_COLOR": "1", "TERM": "dumb"})
		c.Stdin = strings.NewReader(stdin)
		out, err := c.Output()
		return string(out), err
	}
	request := filepath.Join(home, "request.json")
	reqBytes, _ := json.Marshal(recovery.Request{Changes: []recovery.Change{{Action: "replace", Path: path, Content: "new"}}})
	if err := os.WriteFile(request, reqBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := cli("", "prepare", "--request", request)
	if err != nil {
		t.Fatalf("prepare: %v\n%s", err, out)
	}
	var op recovery.Operation
	if err := json.Unmarshal([]byte(out), &op); err != nil || op.Status != recovery.Ready {
		t.Fatalf("prepare output: %v\n%s", err, out)
	}
	// Piped input is never an approval.
	if out, err := cli("a\n", "apply", op.ID); err == nil {
		t.Fatalf("non-terminal input approved an apply: %s", out)
	}
	if got, _ := os.ReadFile(path); string(got) != "original" {
		t.Fatalf("unapproved apply changed the target: %q", got)
	}
	if out, err = cli("", "apply", op.ID, "--confirm", op.Digest); err != nil || !strings.Contains(out, `"status": "committed"`) {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Fatalf("actual target was not changed: %s", got)
	}
	// Restoration does not need config.yaml at all: the plan carries it.
	if err := os.Rename(filepath.Join(cfgDir, config.FileName), filepath.Join(cfgDir, "config.saved")); err != nil {
		t.Fatal(err)
	}
	out, err = cli("", "--state", filepath.Join(cfgDir, "state.db"), "recover", op.ID, "--confirm", op.Digest)
	if err != nil || !strings.Contains(out, `"status": "recovered"`) {
		t.Fatalf("offline restore: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(path); string(got) != "original" {
		t.Fatalf("offline recovery did not restore contents: %s", got)
	}
}
