package cmd

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/scheduler"
)

func TestJobsCLIAndDaemonStatus(t *testing.T) {
	setupCmdHome(t)
	commands := [][]string{
		{"jobs", "add", "--name", "Check disk", "--schedule", "every 5m", "--prompt", "Report disk use."},
		{"jobs", "list"},
		{"daemon", "status"},
		{"jobs", "approvals"},
	}
	for _, args := range commands {
		code, out, errOut := runRootCmd(t, args...)
		if code != 0 {
			t.Fatalf("%v exited %d: %s", args, code, errOut)
		}
		t.Logf("$ cvkeharness %s\n%s", strings.Join(args, " "), strings.TrimSuffix(out, "\n"))
	}
	code, out, errOut := runRootCmd(t, "jobs", "list", "--json")
	if code != 0 {
		t.Fatal(errOut)
	}
	var jobs []scheduler.Job
	if err := json.Unmarshal([]byte(out), &jobs); err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].Name != "Check disk" || jobs[0].State != "scheduled" {
		t.Fatalf("jobs = %+v", jobs)
	}
	id := jobs[0].ID
	for _, command := range []string{"pause", "resume", "run-now"} {
		if code, _, errOut := runRootCmd(t, "jobs", command, id); code != 0 {
			t.Fatal(errOut)
		}
	}
	if code, _, errOut := runRootCmd(t, "jobs", "run-now", id); code == 0 || !strings.Contains(errOut, "active run") {
		t.Fatalf("second run-now: exit %d, %s", code, errOut)
	}
}

func TestDaemonUnitDirectives(t *testing.T) {
	unit := systemdUnit("/usr/local/bin/cvkeharness")
	expected := map[string]string{
		"WorkingDirectory": "%h", "ExecStart": `:"/usr/local/bin/cvkeharness" daemon run`,
		"UMask": "0077", "StateDirectoryMode": "0700", "LimitCORE": "0", "KillMode": "control-group",
		"LockPersonality": "yes", "RestrictSUIDSGID": "yes", "Restart": "on-failure", "RestartPreventExitStatus": "78",
	}
	section := ""
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(line, "[") {
			section = line
		}
		if section != "[Service]" || strings.HasPrefix(line, "#") || line == "" || line == "[Service]" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || expected[key] != value {
			t.Fatalf("unexpected service directive %q", line)
		}
		delete(expected, key)
	}
	if len(expected) != 0 {
		t.Fatalf("missing service directives: %v", expected)
	}
	for _, name := range []string{"NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp"} {
		if strings.Contains(unit, name+"=") {
			t.Errorf("unit contains %s", name)
		}
	}
	if !strings.Contains(unit, "# LoadCredential=") || !strings.Contains(unit, "file://") {
		t.Fatal("missing credential example")
	}
	plist := launchdUnit("/example/<app>", "/example/a & b")
	var parsed struct{ XMLName xml.Name }
	if err := xml.Unmarshal([]byte(plist), &parsed); err != nil || parsed.XMLName.Local != "plist" {
		t.Fatalf("invalid plist: %v", err)
	}
}
