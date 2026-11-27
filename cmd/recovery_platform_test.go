package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func runRecovery(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	command := newRecoveryCommand()
	command.SetIn(strings.NewReader(stdin))
	command.SetOut(&out)
	command.SetErr(&errOut)
	command.SetArgs(args)
	err := command.Execute()
	return out.String(), errOut.String(), err
}

func TestRecoveryPlatformCalculator(t *testing.T) {
	base := t.TempDir()
	request := filepath.Join(base, "math.json")
	err := os.WriteFile(request, []byte(`{"operation":"multiply","left":{"value":"75","unit":"%"},"right":{"value":"8","unit":"GiB"},"output_unit":"MiB","rounding":"exact","expected":"6144"}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(base, "unused-state")
	out, _, err := runRecovery(t, "", "--state", filepath.Join(stateDir, "state.db"), "calculate", "--request", request)
	if err != nil {
		t.Fatalf("calculator must not initialize a recovery executor: %v", err)
	}
	var result struct {
		Value           string `json:"value"`
		Unit            string `json:"unit"`
		ExpectedMatches bool   `json:"expected_matches"`
	}
	if err = json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if result.Value != "6144" || result.Unit != "MiB" || !result.ExpectedMatches {
		t.Fatalf("incorrect checked calculation: %+v", result)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("calculator unexpectedly touched recovery state: %v", err)
	}
}

func TestRecoveryPlatformCLIRefusal(t *testing.T) {
	if recovery.Supported() {
		t.Skip("unsupported-platform CLI contract")
	}
	stateDir := filepath.Join(t.TempDir(), "must-not-be-created")
	_, _, err := runRecovery(t, "", "--state", filepath.Join(stateDir, "state.db"), "identity")
	if !errors.Is(err, recovery.ErrUnsupportedPlatform) {
		t.Fatalf("expected actionable unsupported-platform error, got %v", err)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("unsupported executor touched state: %v", err)
	}
}

// recoveryHome writes a temporary ~/.cvkeharness/config.yaml with one
// recovery root and the given policy overrides; no model is configured.
func recoveryHome(t *testing.T, overrides map[string]string) (home, root string) {
	t.Helper()
	return recoveryHomeProfile(t, "", overrides)
}

// recoveryHomeProfile is recoveryHome under security profile (empty keeps
// the default).
func recoveryHomeProfile(t *testing.T, profile sp.Profile, overrides map[string]string) (home, root string) {
	t.Helper()
	if !recovery.Supported() {
		t.Skip("recovery executor is unsupported on this platform")
	}
	home, cfgDir := setupCmdHome(t)
	// The target root lives outside HOME: setupCmdHome may fall back to a
	// ~/.cvkeharness-cmdtest-* directory, which recovery always protects.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root = filepath.Join(base, "srv")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	if profile != "" {
		cfg.Security.Profile = profile
	}
	for id, v := range overrides {
		if err := cfg.Security.SetOverride(id, v); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Recovery = &recovery.Config{Roots: []string{root}}
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
	return home, root
}

func prepareViaCLI(t *testing.T, home, path, content string) recovery.Operation {
	t.Helper()
	request := filepath.Join(home, "request.json")
	b, _ := json.Marshal(recovery.Request{Changes: []recovery.Change{{Action: "replace", Path: path, Content: content}}})
	if err := os.WriteFile(request, b, 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, err := runRecovery(t, "", "prepare", "--request", request)
	if err != nil {
		t.Fatalf("prepare: %v\n%s", err, out)
	}
	var op recovery.Operation
	if err := json.Unmarshal([]byte(out), &op); err != nil || op.Status != recovery.Ready {
		t.Fatalf("prepare output %s: %v", out, err)
	}
	return op
}

func TestRecoveryCLIConfirmationAndOfflineRestore(t *testing.T) {
	home, root := recoveryHome(t, nil)
	path := filepath.Join(root, "app.conf")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	op := prepareViaCLI(t, home, path, "new")

	// Without --confirm the CLI asks through the approval broker, which
	// never approves when stdin is not a terminal.
	if _, _, err := runRecovery(t, "a\n", "apply", op.ID); err == nil || err.Error() != "Approval requires a terminal. For scripted use, inspect the operation and pass its reviewed digest with --confirm." {
		t.Fatalf("non-terminal approval: %v", err)
	}
	if _, _, err := runRecovery(t, "", "apply", op.ID, "--confirm", strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("wrong digest accepted: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Fatalf("refused apply changed the target: %q", got)
	}
	out, _, err := runRecovery(t, "", "apply", op.ID, "--confirm", op.Digest)
	if err != nil || !strings.Contains(out, `"status": "committed"`) {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Fatalf("applied content %q", got)
	}
	out, _, err = runRecovery(t, "", "inspect", op.ID)
	if err != nil || !strings.Contains(out, op.Digest) {
		t.Fatalf("inspect: %v\n%s", err, out)
	}
	out, _, err = runRecovery(t, "", "recover", op.ID, "--confirm", op.Digest)
	if err != nil || !strings.Contains(out, `"status": "recovered"`) {
		t.Fatalf("recover: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Fatalf("restored content %q", got)
	}
	if out, _, err = runRecovery(t, "", "list"); err != nil || !strings.Contains(out, op.ID) {
		t.Fatalf("list: %v\n%s", err, out)
	}
	// On macOS (and Linux without journald) audit events land in the JSONL
	// fallback beside the state database.
	b, err := os.ReadFile(filepath.Join(home, config.DirName, "audit.jsonl"))
	if err != nil && runtime.GOOS == "darwin" {
		t.Fatalf("audit fallback missing: %v", err)
	}
	if err == nil {
		for _, want := range []string{`"kind":"approval.decided"`, `"kind":"recovery.outcome"`, `"decision":"committed"`, `"decision":"recovered"`} {
			if !bytes.Contains(b, []byte(want)) {
				t.Fatalf("audit log lacks %s:\n%s", want, b)
			}
		}
	}
}

func TestRecoveryCLIPolicyDenyBlocksApplyNotRecover(t *testing.T) {
	home, root := recoveryHome(t, map[string]string{sp.SettingFileOverwrite: "deny"})
	path := filepath.Join(root, "app.conf")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	op := prepareViaCLI(t, home, path, "new")
	if _, _, err := runRecovery(t, "", "apply", op.ID, "--confirm", op.Digest); err == nil || !strings.Contains(err.Error(), "policy denies") {
		t.Fatalf("--confirm bypassed a policy deny: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Fatalf("denied apply changed the target: %q", got)
	}
	// A ready plan that never ran can still be cancelled by recovery.
	out, _, err := runRecovery(t, "", "recover", op.ID, "--confirm", op.Digest)
	if err != nil || !strings.Contains(out, `"status": "recovered"`) {
		t.Fatalf("operator recovery blocked by policy: %v\n%s", err, out)
	}
}

func TestRecoveryCLIExpectTargetAndPrintableOutput(t *testing.T) {
	home, root := recoveryHome(t, nil)
	if _, _, err := runRecovery(t, "", "--expect-target", strings.Repeat("a", 64), "identity"); err == nil {
		t.Fatal("foreign executor identity accepted")
	}
	path := filepath.Join(root, "caf\u00e9\u202e.conf")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	op := prepareViaCLI(t, home, path, "new")
	out, _, err := runRecovery(t, "", "inspect", op.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range out {
		if r > 0x7e || (r < 0x20 && r != '\n') {
			t.Fatalf("non-printable output rune %U in %q", r, out)
		}
	}
	var again recovery.Operation
	if err := json.Unmarshal([]byte(out), &again); err != nil || again.Plan.Entries[0].Path != path {
		t.Fatalf("escaped output did not round-trip: %v %+v", err, again.Plan.Entries)
	}
}

// TestRecoveryCLIWorkDirRefusalSaysToChangeDirectory: the local recovery
// CLI's working directory is the shell's, so under extra_strict a change
// outside it is an unknown command (denied) until the operator cds there.
func TestRecoveryCLIWorkDirRefusalSaysToChangeDirectory(t *testing.T) {
	if !recovery.Supported() {
		t.Skip("recovery executor is unsupported on this platform")
	}
	home, cfgDir := setupCmdHome(t)
	// The root must not be a critical path (where changing directory would
	// not help): macOS's per-user temp directory is under /var.
	parent := ""
	if runtime.GOOS == "darwin" {
		parent = "/tmp"
	}
	base, err := os.MkdirTemp(parent, "cvke-recovery-workdir-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	shellRoot := filepath.Join(base, "srv") // as a shell names it (/tmp on macOS)
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "srv")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.Profile = sp.ProfileExtraStrict
	cfg.Recovery = &recovery.Config{Roots: []string{root}}
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "new.conf")
	request := filepath.Join(home, "request.json")
	b, _ := json.Marshal(recovery.Request{Changes: []recovery.Change{{Action: "create", Path: path, Content: "new"}}})
	if err := os.WriteFile(request, b, 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, err := runRecovery(t, "", "prepare", "--request", request)
	var op recovery.Operation
	if err != nil || json.Unmarshal([]byte(out), &op) != nil || op.Status != recovery.Ready {
		t.Fatalf("prepare: %v\n%s", err, out)
	}
	t.Chdir(home)
	_, _, applyErr := runRecovery(t, "", "apply", op.ID, "--confirm", op.Digest)
	if applyErr == nil {
		t.Fatal("extra_strict applied a change outside the working directory")
	}
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"policy denies", "outside the current directory " + realHome, path, "cd into the directory that holds them", "adjust the security policy"} {
		if !strings.Contains(applyErr.Error(), want) {
			t.Fatalf("refusal lacks %q: %v", want, applyErr)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("denied apply created the target: %v", err)
	}
	t.Chdir(shellRoot)
	if out, _, err := runRecovery(t, "", "apply", op.ID, "--confirm", op.Digest); err != nil || !strings.Contains(out, `"status": "committed"`) {
		t.Fatalf("apply from inside the directory: %v\n%s", err, out)
	}
}
