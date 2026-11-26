package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/spf13/cobra"
)

// recordingServer stands in for the engine and records every request that
// reached it.
type recordingServer struct{ served []recovery.FleetCommand }

func (s *recordingServer) ServeFleet(_ context.Context, c recovery.FleetCommand, _ io.Reader, _ recovery.FleetAuthorizer) recovery.FleetResponse {
	s.served = append(s.served, c)
	return recovery.FleetResponse{Protocol: recovery.FleetProtocol, Status: recovery.FleetOK}
}

// dispatchWith runs the dispatcher for one SSH_ORIGINAL_COMMAND (set when
// present) and reports whether the engine was opened, what it served, the
// audited refusal code and the response.
func dispatchWith(t *testing.T, original string, present bool) (opened bool, server *recordingServer, refused string, resp recovery.FleetResponse, err error) {
	t.Helper()
	server = &recordingServer{}
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetIn(strings.NewReader(""))
	cmd.SetContext(context.Background())
	err = (&recoveryCLI{}).fleetDispatch(cmd, dispatchDeps{
		lookup: func(name string) (string, bool) {
			if name == "SSH_ORIGINAL_COMMAND" && present {
				return original, true
			}
			return "", false
		},
		open:    func() (fleetServer, error) { opened = true; return server, nil },
		refused: func(code, _, _ string) { refused = code },
	})
	if out.Len() > 0 {
		if !bytes.HasSuffix(out.Bytes(), []byte("\n")) || bytes.Count(out.Bytes(), []byte("\n")) != 1 {
			t.Fatalf("response is not one line: %q", out.String())
		}
		if dErr := json.Unmarshal(out.Bytes(), &resp); dErr != nil {
			t.Fatalf("response is not JSON: %v %q", dErr, out.String())
		}
	}
	return
}

func hostileDispatchCommands() []string {
	target, id, digest := strings.Repeat("ab", 32), strings.Repeat("0f", 16), strings.Repeat("9c", 32)
	ref := target + " " + id + " " + digest
	return []string{
		"", " ", "\n", "cvke-fleet/1", "cvke-fleet/1 identity ", "cvke-fleet/1  identity",
		"cvke-fleet/1 identity\n", "cvke-fleet/1 identity\x00", "cvke-fleet/1 identity;id",
		"cvke-fleet/1 identity $(id)", "cvke-fleet/1 identity `id`", "cvke-fleet/1 identity | sh",
		"cvke-fleet/1 identity && reboot", "cvke-fleet/2 identity", "cvke-fleet/1 Identity",
		"cvke-fleet/1 shell", "cvke-fleet/1 reconcile " + ref, "sh", "/bin/bash -i", "sh -c 'id'",
		"scp -f /etc/shadow", "internal-sftp", "rsync --server --sender . /",
		"cvkeharness recovery apply " + id + " --confirm " + digest,
		"cvke-fleet/1 apply " + ref + " extra", "cvke-fleet/1 apply " + target + " " + id,
		"cvke-fleet/1 apply " + strings.ToUpper(ref), "cvke-fleet/1 apply " + target + " " + id + "\n" + digest,
		"cvke-fleet/1 apply " + target + " " + id + " " + digest + "; rm -rf /",
		"cvke-fleet/1 apply " + target + " " + id + " \"" + digest + "\"",
		"cvke-fleet/1 apply " + target + " " + id + " " + digest[:60] + "$(x)",
		"cvke-fleet/1 inspect " + target + " " + id + " *",
		"cvke-fleet/1 inspect " + target + " " + id + " " + digest + " ",
		"cvke-fleet/1 recover ${TARGET} " + id + " " + digest,
		strings.Repeat("x", 1<<16),
	}
}

func TestFleetDispatchRefusesHostileCommands(t *testing.T) {
	hostile := hostileDispatchCommands()
	if len(hostile) < 30 {
		t.Fatalf("only %d hostile cases", len(hostile))
	}
	for _, s := range hostile {
		opened, server, refused, resp, err := dispatchWith(t, s, true)
		var exit dispatchExit
		if opened || len(server.served) != 0 || refused != recovery.CodeBadCommand || !errors.As(err, &exit) || exit.ExitCode() == 0 {
			t.Fatalf("%q: opened=%v served=%v refused=%q err=%v", s, opened, server.served, refused, err)
		}
		if resp.Status != recovery.FleetRefused || resp.Code != recovery.CodeBadCommand || resp.Operation != nil || resp.Detail != "" {
			t.Fatalf("%q: not the fixed refusal: %+v", s, resp)
		}
	}
}

func TestFleetDispatchRefusesInteractiveSession(t *testing.T) {
	opened, _, refused, resp, err := dispatchWith(t, "", false)
	if opened || refused != recovery.CodeNoCommand || resp.Code != recovery.CodeNoCommand || err == nil {
		t.Fatalf("interactive session: opened=%v refused=%q %+v %v", opened, refused, resp, err)
	}
}

func TestFleetDispatchServesExactCommand(t *testing.T) {
	target := strings.Repeat("ab", 32)
	line := "cvke-fleet/1 inspect " + target + " " + strings.Repeat("0f", 16) + " " + strings.Repeat("9c", 32)
	opened, server, refused, resp, err := dispatchWith(t, line, true)
	if err != nil || !opened || refused != "" || len(server.served) != 1 || server.served[0].String() != line || resp.Status != recovery.FleetOK {
		t.Fatalf("opened=%v served=%v refused=%q %+v %v", opened, server.served, refused, resp, err)
	}
}

// Only inputs that are exactly a table line reach the engine.
func FuzzFleetDispatch(f *testing.F) {
	for _, s := range hostileDispatchCommands() {
		f.Add(s)
	}
	f.Add("cvke-fleet/1 identity")
	f.Add("cvke-fleet/1 apply " + strings.Repeat("ab", 32) + " " + strings.Repeat("0f", 16) + " " + strings.Repeat("9c", 32))
	f.Fuzz(func(t *testing.T, s string) {
		opened, server, _, resp, _ := dispatchWith(t, s, true)
		c, parseErr := recovery.ParseFleetCommand(s)
		matches := parseErr == nil && c.String() == s
		if opened != matches || (len(server.served) > 0) != matches {
			t.Fatalf("%q: opened=%v served=%v table match=%v", s, opened, server.served, matches)
		}
		if !matches && (resp.Status != recovery.FleetRefused || resp.Code != recovery.CodeBadCommand) {
			t.Fatalf("%q: refusal %+v", s, resp)
		}
	})
}

// The real command against a real executor: an exact request is served,
// a hostile one is refused with an audit event, a wrong expected identity
// never opens the engine, and an interactive session is refused.
func TestFleetDispatchCommandAgainstExecutor(t *testing.T) {
	// This target delegates fleet changes to enrolled controllers.
	home, root := recoveryHome(t, map[string]string{sp.SettingRemoteMutation: "allow"})
	path := filepath.Join(root, "app.conf")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	op := prepareViaCLI(t, home, path, "new")
	runIn := func(original, stdin string) (recovery.FleetResponse, error) {
		t.Helper()
		t.Setenv("SSH_ORIGINAL_COMMAND", original)
		out, _, err := runRecovery(t, stdin, "fleet-dispatch")
		var resp recovery.FleetResponse
		if dErr := json.Unmarshal([]byte(out), &resp); dErr != nil {
			t.Fatalf("%q: %v %q", original, dErr, out)
		}
		return resp, err
	}
	run := func(original string) (recovery.FleetResponse, error) { t.Helper(); return runIn(original, "") }
	resp, err := run("cvke-fleet/1 identity")
	if err != nil || resp.Status != recovery.FleetOK || resp.Target != op.Target {
		t.Fatalf("identity %+v %v", resp, err)
	}
	ref := op.Target + " " + op.ID + " " + op.Digest
	resp, err = run("cvke-fleet/1 inspect " + ref)
	if err != nil || resp.Operation == nil || resp.Operation.Digest != op.Digest || resp.Operation.Status != recovery.Ready {
		t.Fatalf("inspect %+v %v", resp, err)
	}
	other := strings.Repeat("0", 64)
	resp, err = run("cvke-fleet/1 apply " + other + " " + op.ID + " " + op.Digest)
	if err == nil || resp.Code != recovery.CodeTargetMismatch {
		t.Fatalf("foreign identity %+v %v", resp, err)
	}
	resp, err = run("cvke-fleet/1 apply " + op.Target + " " + op.ID + " " + strings.Repeat("0", 64))
	if err == nil || resp.Code != recovery.CodeDigestMismatch {
		t.Fatalf("wrong digest %+v %v", resp, err)
	}
	resp, err = run("cvke-fleet/1 apply " + ref + "; id")
	if err == nil || resp.Code != recovery.CodeBadCommand {
		t.Fatalf("injection %+v %v", resp, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Fatalf("refused requests changed the target: %q", got)
	}
	resp, err = run("cvke-fleet/1 apply " + ref)
	if err != nil || resp.Operation == nil || resp.Operation.Status != recovery.Committed {
		t.Fatalf("apply %+v %v", resp, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Fatalf("apply did not change the target: %q", got)
	}
	resp, err = run("cvke-fleet/1 recover " + ref)
	if err != nil || resp.Operation == nil || resp.Operation.Status != recovery.Recovered {
		t.Fatalf("recover %+v %v", resp, err)
	}
	// Remote prepare: the plan arrives on stdin and is validated by this
	// executor's own rules.
	plan, _ := json.Marshal(recovery.Request{Changes: []recovery.Change{{Action: "replace", Path: path, Content: "remote"}}})
	resp, err = runIn("cvke-fleet/1 prepare "+op.Target, string(plan))
	if err != nil || resp.Operation == nil || resp.Operation.Status != recovery.Ready || resp.Operation.Plan.Entries[0].Path != path {
		t.Fatalf("remote prepare %+v %v", resp, err)
	}
	outside, _ := json.Marshal(recovery.Request{Changes: []recovery.Change{{Action: "replace", Path: filepath.Join(home, "outside"), Content: "x"}}})
	for stdin, code := range map[string]string{string(outside): recovery.CodePrepareRefused, `{"changes":[],"extra":1}`: recovery.CodeBadPayload, string(plan) + string(plan): recovery.CodeBadPayload, `{"ssh_service":"mgmt","changes":[{"action":"replace","path":"/x"}]}`: recovery.CodeUnsupportedPlan} {
		if resp, err = runIn("cvke-fleet/1 prepare "+op.Target, stdin); err == nil || resp.Code != code || resp.Status != recovery.FleetRefused {
			t.Fatalf("prepare %.40q: %+v %v", stdin, resp, err)
		}
	}
	resp, err = run("cvke-fleet/1 diag-fingerprint " + op.Target + " " + path)
	if err != nil || resp.File == nil || resp.File.SHA256 != fileSHA(t, path) {
		t.Fatalf("fingerprint %+v %v", resp, err)
	}
	if err = os.Unsetenv("SSH_ORIGINAL_COMMAND"); err != nil {
		t.Fatal(err)
	}
	out, _, err := runRecovery(t, "", "fleet-dispatch")
	if err == nil || !strings.Contains(out, recovery.CodeNoCommand) {
		t.Fatalf("interactive session served: %v %s", err, out)
	}
	dir, err := config.Dir()
	if err != nil {
		t.Fatal(err)
	}
	audit, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("no audit log: %v", err)
	}
	if !bytes.Contains(audit, []byte(`fleet-dispatch refused (bad_command)`)) || !bytes.Contains(audit, []byte(`fleet-dispatch refused (no_command)`)) || bytes.Contains(audit, []byte("; id")) {
		t.Fatalf("refusals not audited (or the hostile command was): %s", audit)
	}
}

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// dispatchAs runs one fleet-dispatch session with stdin as its payload.
func dispatchAs(t *testing.T, original, stdin string) (recovery.FleetResponse, error) {
	t.Helper()
	t.Setenv("SSH_ORIGINAL_COMMAND", original)
	out, _, err := runRecovery(t, stdin, "fleet-dispatch")
	var resp recovery.FleetResponse
	if dErr := json.Unmarshal([]byte(out), &resp); dErr != nil {
		t.Fatalf("%q: %v %q", original, dErr, out)
	}
	return resp, err
}

// The target's own policy decides a controller's prepare, apply and
// recover: deny is a typed refusal, and ask (no operator is present on the
// target) is a typed refusal naming remote.mutations: allow or a local
// confirmation. Nothing changes on the target either way.
func TestFleetDispatchEnforcesTargetPolicy(t *testing.T) {
	cases := []struct {
		name      string
		profile   sp.Profile
		overrides map[string]string
		prepare   string // refusal code for a controller's prepare
		apply     string // refusal code for apply of a locally prepared plan
	}{
		{"reasonable default asks", "", nil, recovery.CodeLocalApproval, recovery.CodeLocalApproval},
		{"remote.mutations deny", "", map[string]string{sp.SettingRemoteMutation: "deny"}, recovery.CodePolicyDenied, recovery.CodePolicyDenied},
		{"extra_strict", sp.ProfileExtraStrict, nil, recovery.CodePolicyDenied, recovery.CodePolicyDenied},
		// Delegation does not lift a denial: with no interactive working
		// directory every target path is an unknown/critical effect, which
		// extra_strict denies. Prepare already evaluates the requested
		// changes' effects.
		{"extra_strict delegating", sp.ProfileExtraStrict, map[string]string{sp.SettingRemoteMutation: "allow"}, recovery.CodePolicyDenied, recovery.CodePolicyDenied},
		{"file overwrite denied", "", map[string]string{sp.SettingRemoteMutation: "allow", sp.SettingFileOverwrite: "deny"}, recovery.CodePolicyDenied, recovery.CodePolicyDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			home, root := recoveryHomeProfile(t, c.profile, c.overrides)
			path := filepath.Join(root, "app.conf")
			if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			op := prepareViaCLI(t, home, path, "new")
			plan, _ := json.Marshal(recovery.Request{Changes: []recovery.Change{{Action: "replace", Path: path, Content: "remote"}}})
			resp, err := dispatchAs(t, "cvke-fleet/1 prepare "+op.Target, string(plan))
			if err == nil || resp.Status != recovery.FleetRefused || resp.Code != c.prepare || resp.Operation != nil {
				t.Fatalf("prepare %+v %v", resp, err)
			}
			ref := op.Target + " " + op.ID + " " + op.Digest
			resp, err = dispatchAs(t, "cvke-fleet/1 apply "+ref, "")
			if err == nil || resp.Status != recovery.FleetRefused || resp.Code != c.apply {
				t.Fatalf("apply %+v %v", resp, err)
			}
			if c.apply == recovery.CodeLocalApproval && (!strings.Contains(resp.Detail, "remote.mutations: allow") || !strings.Contains(resp.Detail, "--confirm")) {
				t.Fatalf("ask refusal does not say how to delegate or confirm: %q", resp.Detail)
			}
			if got, _ := os.ReadFile(path); string(got) != "old" {
				t.Fatalf("a refused controller request changed the target: %q", got)
			}
			if after, _ := dispatchAs(t, "cvke-fleet/1 inspect "+ref, ""); after.Operation == nil || after.Operation.Status != recovery.Ready {
				t.Fatalf("operation moved: %+v", after)
			}
			dir, err := config.Dir()
			if err != nil {
				t.Fatal(err)
			}
			audit, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
			if !bytes.Contains(audit, []byte(recovery.CodeLocalApproval)) && !bytes.Contains(audit, []byte(recovery.CodePolicyDenied)) {
				t.Fatalf("refusal not audited: %s", audit)
			}
		})
	}
}

// Restoration over the fleet is gated like apply: under the default policy
// the controller cannot recover either, while the local operator can.
func TestFleetDispatchRecoverNeedsDelegation(t *testing.T) {
	home, root := recoveryHome(t, nil)
	path := filepath.Join(root, "app.conf")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	op := prepareViaCLI(t, home, path, "new")
	if _, _, err := runRecovery(t, "", "apply", op.ID, "--confirm", op.Digest); err != nil {
		t.Fatal(err)
	}
	ref := op.Target + " " + op.ID + " " + op.Digest
	resp, err := dispatchAs(t, "cvke-fleet/1 recover "+ref, "")
	if err == nil || resp.Code != recovery.CodeLocalApproval {
		t.Fatalf("fleet recover under ask: %+v %v", resp, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Fatalf("refused recover changed the target: %q", got)
	}
	if _, _, err := runRecovery(t, "", "recover", op.ID, "--confirm", op.Digest); err != nil {
		t.Fatalf("local operator recovery: %v", err)
	}
}
