package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

func policyWithServiceLists(t *testing.T, allow, deny []string) securitypolicy.EffectivePolicy {
	t.Helper()
	sel := securitypolicy.DefaultSelection()
	sel.Lists = map[string][]string{}
	if len(allow) > 0 {
		sel.Lists[securitypolicy.ListServiceAllow] = allow
	}
	if len(deny) > 0 {
		sel.Lists[securitypolicy.ListServiceDeny] = deny
	}
	p, err := securitypolicy.Resolve(sel)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// testDeadline bounds fake-binary work that a test waits to finish: far
// longer than any run takes, so machine load cannot turn a slow /bin/sh
// start into a timeout. A test that must see a timeout uses
// growingDeadlines instead.
const testDeadline = 10 * time.Minute

func newManageTool(t *testing.T, cfg ServiceManageConfig) *serviceManageTool {
	t.Helper()
	if cfg.Host == "" {
		cfg.Host = "prod-web-01"
	}
	if cfg.VerifyTimeout == 0 {
		cfg.VerifyTimeout = testDeadline
	}
	if cfg.VerifyInterval == 0 {
		cfg.VerifyInterval = 20 * time.Millisecond
	}
	if cfg.QueryTimeout == 0 {
		cfg.QueryTimeout = testDeadline
	}
	if cfg.CommandTimeout == 0 {
		cfg.CommandTimeout = testDeadline
	}
	tool, err := NewServiceManage(cfg)
	if err != nil {
		t.Fatalf("NewServiceManage: %v", err)
	}
	return tool.(*serviceManageTool)
}

// growingDeadlines runs attempt with verification deadlines that grow until
// it reports that the run observed what the test waits for (for example at
// least one state poll before the deadline expired). A loaded machine only
// needs a later, longer attempt; the result never depends on how fast the
// machine is.
func growingDeadlines(t *testing.T, attempt func(deadline time.Duration) (observed bool)) {
	t.Helper()
	for _, d := range []time.Duration{100 * time.Millisecond, time.Second, 10 * time.Second, time.Minute} {
		if attempt(d) {
			return
		}
	}
	t.Fatal("no attempt observed the expected state before its deadline, even with a one-minute deadline")
}

func setupUserRuntimeDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old := userRuntimeRoot
	userRuntimeRoot = root
	t.Cleanup(func() { userRuntimeRoot = old })
	return dir
}

func writeFakeBin(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// makeStatefulSystemctl creates fake systemctl and journalctl scripts in dir.
// Mutating invocations record their exact argv (one line per call, arguments
// separated by '|') into logFile and update stateFile so post-action
// verification observes the transition.
// fakeUnitID is sh for a fake systemctl show: the Id and Names of the unit
// named by the last argument (".service" added to a bare name).
const fakeUnitID = `for a in "$@"; do u=$a; done; case "$u" in *.*) ;; *) u="$u.service";; esac; printf 'Id=%s\nNames=%s\n' "$u" "$u"`

func makeStatefulSystemctl(t *testing.T, dir, logFile, stateFile, journalBody string) {
	t.Helper()
	systemctlScript := `
LOG=` + logFile + `
STATE=` + stateFile + `
# Check for "show" (either $1=show or $1=--user $2=show)
if [ "$1" = "show" ] || [ "$2" = "show" ]; then
  if [ -f "$STATE" ]; then
    /bin/cat "$STATE"
  else
    printf 'LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nUnitFileState=enabled\n'
  fi
  printf 'InvocationID=%032d\n' "$(/bin/cat "$STATE.inv" 2>/dev/null || echo 1)"
  ` + fakeUnitID + `
  exit 0
fi
# Record exact argv for mutating commands.
line=""
for a in "$@"; do
  if [ -n "$line" ]; then line="$line|$a"; else line="$a"; fi
done
printf '%s\n' "$line" >> "$LOG"
action="$1"
if [ "$action" = "--user" ]; then action="$2"; fi
case "$action" in
  start|restart|reload)
    printf 'LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nUnitFileState=enabled\n' > "$STATE"
    [ "$action" = reload ] || echo $(( $(/bin/cat "$STATE.inv" 2>/dev/null || echo 1) + 1 )) > "$STATE.inv";;
  stop)
    printf 'LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nUnitFileState=enabled\n' > "$STATE";;
  enable)
    printf 'LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nUnitFileState=enabled\n' > "$STATE";;
  disable)
    printf 'LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nUnitFileState=disabled\n' > "$STATE";;
esac
exit 0
`
	writeFakeBin(t, dir, "systemctl", systemctlScript)
	if journalBody == "" {
		journalBody = `printf 'Nov 25 23:00:01 host nginx[12]: failed to bind :80\nNov 25 23:00:02 host nginx[12]: token=AKIAABCDEFGHIJKLMNOP\n'`
	}
	writeFakeBin(t, dir, "journalctl", journalBody)
}

func TestServiceManageLinuxArgvAllActionsAndScopes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell scripts require POSIX /bin/sh")
	}
	setupUserRuntimeDir(t)
	binDir := realTempDir(t)
	logFile := filepath.Join(t.TempDir(), "calls.log")
	stateFile := filepath.Join(t.TempDir(), "state.txt")
	makeStatefulSystemctl(t, binDir, logFile, stateFile, "")

	tool := newManageTool(t, ServiceManageConfig{
		Policy:      policyWithServiceLists(t, nil, nil),
		GOOS:        "linux",
		TrustedPath: []string{binDir},
	})
	// Simulate root so system scope invokes systemctl directly without sudo.
	tool.geteuid = func() int { return 0 }

	cases := []struct {
		raw      string
		wantArgv string
		wantOut  string
	}{
		{`{"action":"restart","unit":"nginx.service"}`, "restart|--no-pager|--no-ask-password|--|nginx.service", "verified: active (running), enabled"},
		{`{"action":"reload","unit":"nginx.service"}`, "reload|--no-pager|--no-ask-password|--|nginx.service", "verified: active (running), enabled"},
		{`{"action":"start","unit":"app@1.service"}`, "start|--no-pager|--no-ask-password|--|app@1.service", "verified: active (running), enabled"},
		{`{"action":"stop","unit":"nginx.service"}`, "stop|--no-pager|--no-ask-password|--|nginx.service", "verified: inactive (dead), enabled"},
		{`{"action":"enable","unit":"backup.timer"}`, "enable|--no-pager|--no-ask-password|--|backup.timer", "verified: inactive (dead), enabled"},
		{`{"action":"disable","unit":"backup.timer"}`, "disable|--no-pager|--no-ask-password|--|backup.timer", "verified: inactive (dead), disabled"},
		{`{"action":"daemon-reload"}`, "daemon-reload|--no-pager|--no-ask-password", "systemd manager configuration reloaded"},
		{`{"action":"restart","unit":"worker.service","scope":"user"}`, "--user|restart|--no-pager|--no-ask-password|--|worker.service", "verified: active (running), enabled"},
		{`{"action":"daemon-reload","scope":"user"}`, "--user|daemon-reload|--no-pager|--no-ask-password", "systemd manager configuration reloaded"},
	}

	for _, tc := range cases {
		_ = os.Remove(logFile)
		res, err := tool.Run(context.Background(), json.RawMessage(tc.raw))
		if err != nil {
			t.Fatalf("Run(%s) error: %v (out=%q)", tc.raw, err, res.Output)
		}
		gotBytes, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("Run(%s) did not invoke systemctl: %v", tc.raw, err)
		}
		if got := strings.TrimSpace(string(gotBytes)); got != tc.wantArgv {
			t.Errorf("Run(%s) argv = %q, want %q", tc.raw, got, tc.wantArgv)
		}
		if !strings.Contains(res.Output, tc.wantOut) {
			t.Errorf("Run(%s) output = %q, want %q", tc.raw, res.Output, tc.wantOut)
		}
		if res.Taint != "" {
			t.Errorf("Run(%s) unexpected taint %q on success", tc.raw, res.Taint)
		}
	}
}

func TestServiceManageOptionInjectionRejectedBeforeExec(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell scripts require POSIX /bin/sh")
	}
	binDir := realTempDir(t)
	marker := filepath.Join(t.TempDir(), "ran")
	for _, name := range []string{"systemctl", "launchctl", "journalctl"} {
		writeFakeBin(t, binDir, name, ": > "+marker)
	}
	tool := newManageTool(t, ServiceManageConfig{
		Policy:      policyWithServiceLists(t, nil, nil),
		GOOS:        "linux",
		TrustedPath: []string{binDir},
	})
	tool.geteuid = func() int { return 0 }

	bad := []string{
		`{"action":"restart","unit":"--job-mode=replace-irreversibly"}`,
		`{"action":"restart","unit":"-H"}`,
		`{"action":"restart","unit":"-nginx.service"}`,
		`{"action":"restart","unit":"nginx.service\n--root=/"}`,
		`{"action":"restart","unit":"nginx.service --root=/"}`,
		`{"action":"restart","unit":"nginx*"}`,
		`{"action":"restart","unit":"nginx?.service"}`,
		`{"action":"restart","unit":"../etc/passwd"}`,
		`{"action":"restart","unit":"nginx;id"}`,
		`{"action":"restart","unit":""}`,
		`{"action":"restart"}`,
		`{"action":"daemon-reload","unit":"nginx.service"}`,
		`{"action":"restart","unit":"nginx.service","scope":"--system"}`,
		`{"action":"restart","unit":"nginx.service","unknown":"x"}`,
		`{"action":"mask","unit":"nginx.service"}`,
		`{"action":"restart","unit":"` + strings.Repeat("a", 256) + `"}`,
		`[]`,
		`{"action":"restart","unit":"nginx.service"}{"extra":1}`,
	}
	for _, raw := range bad {
		if _, err := tool.Effects(json.RawMessage(raw)); err == nil {
			t.Errorf("Effects(%s) succeeded, want error", raw)
		}
		if err := tool.Precheck(json.RawMessage(raw)); err == nil {
			t.Errorf("Precheck(%s) succeeded, want error", raw)
		}
		if _, err := tool.Review(context.Background(), json.RawMessage(raw)); err == nil {
			t.Errorf("Review(%s) succeeded, want error", raw)
		}
		if _, err := tool.Run(context.Background(), json.RawMessage(raw)); err == nil {
			t.Errorf("Run(%s) succeeded, want error", raw)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a rejected call executed a subprocess")
	}
}

func TestServiceManageAllowDenyLists(t *testing.T) {
	tool := newManageTool(t, ServiceManageConfig{
		Policy: policyWithServiceLists(t,
			[]string{"nginx.service", "app-*", "worker"},
			[]string{"app-secret*", "nginx.service", "postgres.service"},
		),
		GOOS: "linux",
	})

	refused := []string{
		`{"action":"restart","unit":"nginx.service"}`,      // deny beats allow (exact)
		`{"action":"restart","unit":"nginx"}`,              // bare name canonicalized to nginx.service
		`{"action":"restart","unit":"app-secret.service"}`, // deny beats allow (prefix)
		`{"action":"restart","unit":"postgres"}`,           // bare name matches postgres.service in deny
		`{"action":"restart","unit":"redis.service"}`,      // not in non-empty allow list
		`{"action":"restart","unit":"worker.timer"}`,       // .timer does not match bare "worker" (.service)
	}
	for _, raw := range refused {
		err := tool.Precheck(json.RawMessage(raw))
		if !errors.Is(err, ErrNotApprovable) {
			t.Errorf("Precheck(%s) = %v, want ErrNotApprovable", raw, err)
		}
		var re *RefusalError
		if !errors.As(err, &re) {
			t.Errorf("Precheck(%s) err type = %T, want *RefusalError", raw, err)
		}
		if _, rerr := tool.Review(context.Background(), json.RawMessage(raw)); !errors.Is(rerr, ErrNotApprovable) {
			t.Errorf("Review(%s) = %v, want ErrNotApprovable", raw, rerr)
		}
		if _, rerr := tool.Run(context.Background(), json.RawMessage(raw)); !errors.Is(rerr, ErrNotApprovable) {
			t.Errorf("Run(%s) = %v, want ErrNotApprovable", raw, rerr)
		}
	}

	allowed := []string{
		`{"action":"restart","unit":"app-web.service"}`,
		`{"action":"stop","unit":"app-worker"}`,
		`{"action":"restart","unit":"worker.service"}`,
		`{"action":"daemon-reload"}`,
	}
	for _, raw := range allowed {
		if err := tool.Precheck(json.RawMessage(raw)); err != nil {
			t.Errorf("Precheck(%s) = %v, want nil", raw, err)
		}
	}
}

func TestServiceManageBuiltinRefusalsIgnoreAllowList(t *testing.T) {
	tool := newManageTool(t, ServiceManageConfig{
		Policy:   policyWithServiceLists(t, []string{"*"}, nil),
		SelfUnit: "my-cvke-agent.service",
		GOOS:     "linux",
	})

	// SSH stop/disable/restart must refuse and direct to the recovery tool.
	for _, unit := range []string{"ssh.service", "sshd.service", "ssh", "sshd", "sshd@1.service", "ssh.socket"} {
		for _, act := range []string{"stop", "disable", "restart"} {
			raw := fmt.Sprintf(`{"action":%q,"unit":%q}`, act, unit)
			err := tool.Precheck(json.RawMessage(raw))
			if !errors.Is(err, ErrNotApprovable) || !strings.Contains(err.Error(), "Change it through an operator session with out-of-band access") {
				t.Errorf("Precheck(%s) = %v, want an out-of-band refusal", raw, err)
			}
		}
	}
	// Starting ssh.service is not blocked by the built-in self-lockout rule.
	if err := tool.Precheck(json.RawMessage(`{"action":"start","unit":"ssh.service"}`)); err != nil {
		t.Errorf("Precheck(start ssh.service) = %v, want nil", err)
	}

	// Critical units + configurable SelfUnit refused on stop/disable/restart.
	for _, unit := range []string{
		"systemd-logind", "systemd-logind.service",
		"dbus", "dbus.service", "dbus-broker.service",
		"systemd-journald", "systemd-journald.service", "systemd-journald.socket",
		"my-cvke-agent.service", "my-cvke-agent",
	} {
		for _, act := range []string{"stop", "disable", "restart"} {
			raw := fmt.Sprintf(`{"action":%q,"unit":%q}`, act, unit)
			if err := tool.Precheck(json.RawMessage(raw)); !errors.Is(err, ErrNotApprovable) {
				t.Errorf("Precheck(%s) = %v, want ErrNotApprovable", raw, err)
			}
		}
	}

	// Power and recovery targets refused for ALL actions including start.
	for _, unit := range []string{
		"emergency.target", "rescue.target", "poweroff.target", "reboot.target", "halt.target",
		"poweroff", "reboot", "halt", "rescue", "emergency",
	} {
		for _, act := range []string{"start", "restart", "stop", "enable", "disable", "reload"} {
			raw := fmt.Sprintf(`{"action":%q,"unit":%q}`, act, unit)
			if err := tool.Precheck(json.RawMessage(raw)); !errors.Is(err, ErrNotApprovable) {
				t.Errorf("Precheck(%s) = %v, want ErrNotApprovable", raw, err)
			}
		}
	}

	// Default SelfUnit (cvkeharness.service) is protected when SelfUnit is unset.
	defTool := newManageTool(t, ServiceManageConfig{
		Policy: policyWithServiceLists(t, []string{"*"}, nil),
		GOOS:   "linux",
	})
	if err := defTool.Precheck(json.RawMessage(`{"action":"stop","unit":"cvkeharness.service"}`)); !errors.Is(err, ErrNotApprovable) {
		t.Errorf("default SelfUnit stop = %v, want ErrNotApprovable", err)
	}
}

func TestServiceManageSudoPathAndPasswordFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sudo path is Unix-only")
	}
	binDir := realTempDir(t)
	logFile := filepath.Join(t.TempDir(), "calls.log")
	stateFile := filepath.Join(t.TempDir(), "state.txt")
	makeStatefulSystemctl(t, binDir, logFile, stateFile, "")

	tool := newManageTool(t, ServiceManageConfig{
		Policy:      policyWithServiceLists(t, nil, nil),
		GOOS:        "linux",
		TrustedPath: []string{binDir},
	})
	tool.geteuid = func() int { return 1000 }

	// 1. Effects must declare both service_changes and privilege_escalation for non-root system scope.
	effs, err := tool.Effects(json.RawMessage(`{"action":"restart","unit":"nginx.service"}`))
	if err != nil {
		t.Fatal(err)
	}
	var settings []string
	for _, e := range effs {
		settings = append(settings, e.Setting)
	}
	if !slices.Equal(settings, []string{securitypolicy.SettingServiceChanges, securitypolicy.SettingPrivilegeEscalation}) {
		t.Fatalf("system scope effects = %v, want service_changes + privilege_escalation", settings)
	}
	// User scope must NOT declare privilege_escalation.
	userEffs, err := tool.Effects(json.RawMessage(`{"action":"restart","unit":"nginx.service","scope":"user"}`))
	if err != nil || len(userEffs) != 1 || userEffs[0].Setting != securitypolicy.SettingServiceChanges {
		t.Fatalf("user scope effects = %v, err=%v", userEffs, err)
	}

	t.Run("resolved sudo argv", func(t *testing.T) {
		if _, err := proc.Resolve("sudo"); err != nil {
			t.Skipf("trusted sudo is unavailable: %v", err)
		}
		a, _ := tool.parse(json.RawMessage(`{"action":"restart","unit":"nginx.service"}`))
		argv, _, err := tool.execArgv(a)
		if err != nil {
			t.Fatalf("real proc.SudoArgv execArgv: %v", err)
		}
		if len(argv) < 4 || filepath.Base(argv[0]) != "sudo" || argv[1] != "-n" || argv[2] != filepath.Join(binDir, "systemctl") {
			t.Fatalf("unexpected sudo argv: %q", argv)
		}
	})

	// 3. Hermetic fake-sudo wrapper (named mock-elevate so proc.checkPrivilege
	// lets a non-root test script run) verifies -n is passed and maps password errors.
	sudoLog := filepath.Join(t.TempDir(), "sudo.log")
	okWrapper := writeFakeBin(t, t.TempDir(), "mock-elevate", `
printf '%s\n' "$*" > `+sudoLog+`
if [ "$1" != "-n" ]; then echo "missing -n" >&2; exit 99; fi
shift
exec "$@"
`)
	tool.sudoArgvFn = func(tier proc.Tier, argv []string) ([]string, error) {
		if tier != proc.TierB || argv[0] != "sudo" {
			return nil, fmt.Errorf("bad sudoArgv call: tier=%s argv=%q", tier, argv)
		}
		return append([]string{okWrapper, "-n"}, argv[1:]...), nil
	}
	res, err := tool.Run(context.Background(), json.RawMessage(`{"action":"restart","unit":"nginx.service"}`))
	if err != nil {
		t.Fatalf("sudo success Run: %v (out=%q)", err, res.Output)
	}
	logged, _ := os.ReadFile(sudoLog)
	if !strings.HasPrefix(string(logged), "-n "+filepath.Join(binDir, "systemctl")+" restart") {
		t.Errorf("sudo wrapper received %q", string(logged))
	}

	// 4. Password-required stderr maps to proc.ErrSudoPassword with sudoers hint.
	pwWrapper := writeFakeBin(t, t.TempDir(), "mock-elevate-pw", `
echo "sudo: a password is required" >&2
exit 1
`)
	tool.sudoArgvFn = func(tier proc.Tier, argv []string) ([]string, error) {
		return append([]string{pwWrapper, "-n"}, argv[1:]...), nil
	}
	_, err = tool.Run(context.Background(), json.RawMessage(`{"action":"restart","unit":"nginx.service"}`))
	if !errors.Is(err, proc.ErrSudoPassword) {
		t.Fatalf("err = %v, want proc.ErrSudoPassword", err)
	}
	if !strings.Contains(err.Error(), "NOPASSWD:") || !strings.Contains(err.Error(), "nginx.service") {
		t.Errorf("sudo password error lacks concrete sudoers rule: %v", err)
	}
}

func TestServiceManageVerificationPollingFailureAndTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell scripts require POSIX /bin/sh")
	}

	t.Run("polls through transient activating to active", func(t *testing.T) {
		binDir := realTempDir(t)
		counter := filepath.Join(t.TempDir(), "count")
		writeFakeBin(t, binDir, "systemctl", `
if [ "$1" = "show" ]; then
  n=$(/bin/cat `+counter+` 2>/dev/null || echo 0)
  n=$((n + 1))
  echo "$n" > `+counter+`
  if [ "$n" -lt 3 ]; then
    printf 'LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nUnitFileState=enabled\n'
  else
    printf 'LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nUnitFileState=enabled\n'
  fi
  `+fakeUnitID+`
  exit 0
fi
exit 0
`)
		tool := newManageTool(t, ServiceManageConfig{
			Policy: policyWithServiceLists(t, nil, nil), GOOS: "linux", TrustedPath: []string{binDir},
			VerifyInterval: 15 * time.Millisecond,
		})
		tool.geteuid = func() int { return 0 }
		res, err := tool.Run(context.Background(), json.RawMessage(`{"action":"restart","unit":"slow.service"}`))
		if err != nil || !strings.Contains(res.Output, "verified: active (running)") {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	})

	t.Run("failed state includes tainted masked journal tail", func(t *testing.T) {
		binDir := realTempDir(t)
		journalArgv := filepath.Join(t.TempDir(), "jargv")
		writeFakeBin(t, binDir, "systemctl", `
if [ "$1" = "show" ]; then
  printf 'LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nUnitFileState=enabled\n'
  `+fakeUnitID+`
  exit 0
fi
exit 0
`)
		writeFakeBin(t, binDir, "journalctl", `
printf '%s\n' "$*" > `+journalArgv+`
printf 'Nov 25 23:00:01 host nginx[1]: bind failed\nNov 25 23:00:02 host nginx[1]: AWS_KEY=AKIAABCDEFGHIJKLMNOP\n'
`)
		tool := newManageTool(t, ServiceManageConfig{
			Policy: policyWithServiceLists(t, nil, nil), GOOS: "linux", TrustedPath: []string{binDir},
		})
		tool.geteuid = func() int { return 0 }
		res, err := tool.Run(context.Background(), json.RawMessage(`{"action":"restart","unit":"nginx.service"}`))
		if err == nil || !strings.Contains(err.Error(), "verification failed") || !strings.Contains(err.Error(), "failed (failed)") {
			t.Fatalf("err = %v, want failed verification error", err)
		}
		if res.Taint != "service_manage:journal:nginx.service" {
			t.Errorf("Taint = %q, want service_manage:journal:nginx.service", res.Taint)
		}
		if !strings.Contains(res.Output, "bind failed") || !strings.Contains(res.Output, "untrusted log output") {
			t.Errorf("output missing journal tail/framing:\n%s", res.Output)
		}
		if strings.Contains(res.Output, "AKIAABCDEFGHIJKLMNOP") {
			t.Errorf("secret leaked in journal tail:\n%s", res.Output)
		}
		gotJ, _ := os.ReadFile(journalArgv)
		if got := strings.TrimSpace(string(gotJ)); got != "-u nginx.service -n 20 --no-pager" {
			t.Errorf("journalctl argv = %q, want '-u nginx.service -n 20 --no-pager'", got)
		}
	})

	t.Run("timeout includes last state and tainted journal tail", func(t *testing.T) {
		binDir := realTempDir(t)
		writeFakeBin(t, binDir, "systemctl", `
if [ "$1" = "show" ]; then
  printf 'LoadState=loaded\nActiveState=activating\nSubState=start-pre\nResult=success\nUnitFileState=enabled\n'
  `+fakeUnitID+`
  exit 0
fi
exit 0
`)
		writeFakeBin(t, binDir, "journalctl", `echo "Nov 25 23:00:05 host stuck[1]: waiting for database"`)
		growingDeadlines(t, func(deadline time.Duration) bool {
			tool := newManageTool(t, ServiceManageConfig{
				Policy: policyWithServiceLists(t, nil, nil), GOOS: "linux", TrustedPath: []string{binDir},
				VerifyTimeout: deadline, VerifyInterval: 15 * time.Millisecond,
			})
			tool.geteuid = func() int { return 0 }
			res, err := tool.Run(context.Background(), json.RawMessage(`{"action":"start","unit":"stuck.service"}`))
			if err == nil || !strings.Contains(err.Error(), "timed out") {
				t.Fatalf("err = %v, want timeout", err)
			}
			if !strings.Contains(err.Error(), "activating (start-pre)") {
				return false // the deadline expired before the first poll answered
			}
			if res.Taint != "service_manage:journal:stuck.service" || !strings.Contains(res.Output, "waiting for database") {
				t.Errorf("timeout result missing tainted journal: taint=%q out=\n%s", res.Taint, res.Output)
			}
			return true
		})
	})
}

func TestServiceManageEffectCardGolden(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell scripts require POSIX /bin/sh")
	}
	binDir := realTempDir(t)
	stateFile := filepath.Join(t.TempDir(), "state.txt")
	makeStatefulSystemctl(t, binDir, filepath.Join(t.TempDir(), "calls.log"), stateFile, "")

	tool := newManageTool(t, ServiceManageConfig{
		Policy:      policyWithServiceLists(t, nil, nil),
		GOOS:        "linux",
		Host:        "web-01.internal",
		TrustedPath: []string{binDir},
	})
	tool.geteuid = func() int { return 0 }

	fixedNow := time.Date(2026, 11, 25, 23, 0, 0, 0, time.UTC)
	sysBin := filepath.Join(binDir, "systemctl")

	restartCard, err := tool.Review(context.Background(), json.RawMessage(`{"action":"restart","unit":"nginx.service"}`))
	if err != nil {
		t.Fatalf("Review(restart): %v", err)
	}
	if restartCard.Confined || restartCard.DryRun {
		t.Errorf("mutation card must leave Confined/DryRun false: %+v", restartCard)
	}
	if restartCard.Tier != approval.Tier1 || restartCard.Tier < approval.EffectiveTier(restartCard) {
		t.Errorf("restart Tier = %v, EffectiveTier = %v", restartCard.Tier, approval.EffectiveTier(restartCard))
	}
	if restartCard.Reversibility != approval.Reversible || restartCard.SalientTarget != "nginx.service" {
		t.Errorf("restart rev=%q salient=%q", restartCard.Reversibility, restartCard.SalientTarget)
	}
	if wantCmd := sysBin + " restart --no-pager --no-ask-password -- nginx.service"; restartCard.Command != wantCmd {
		t.Errorf("restart Command = %q, want %q", restartCard.Command, wantCmd)
	}
	// Replace only the temp-dir binary path with /usr/bin/systemctl for exact byte-for-byte golden comparison at width 80.
	restartCardNorm := restartCard
	restartCardNorm.Command = strings.Replace(restartCard.Command, sysBin, "/usr/bin/systemctl", 1)
	restartRendered := approval.FormatCard(approval.Request{
		ID:          "req-restart",
		Card:        restartCardNorm,
		Reason:      "policy setting system.service_changes requires approval",
		GrantDigest: "0123456789abcdef0123456789abcdef01234567",
		ExpiresAt:   fixedNow.Add(15 * time.Minute),
	}, approval.FormatOptions{Now: fixedNow, Width: 80})

	wantRestart := strings.Join([]string{
		"------------------------------------------------------------------------",
		"APPROVAL REQUIRED  [Tier 1 · Single-use]",
		"------------------------------------------------------------------------",
		"Target:        web-01.internal · unknown env (unverified)",
		"Reversibility: Reversible (Restart — the previous process state is not restored)",
		"Undo:          Running state only: a restart cannot restore in-memory state or",
		"               dropped connections",
		"Action:        service_manage — Restart nginx.service (system scope)",
		"Reason:        policy setting system.service_changes requires approval",
		"",
		"Command:",
		"  /usr/bin/systemctl restart --no-pager --no-ask-password -- nginx.service",
		"",
		"Changes:",
		"  1. [service] restart nginx.service",
		"     active (running), enabled -> active (running), new invocation",
		"",
		"Effects:",
		"  1. system.service_changes: restart service (system scope) (nginx.service)",
		"",
		"Scope:         Single-use approval. Respond within 15 minutes.",
		"Binds action:  0123456789ab...",
		"------------------------------------------------------------------------",
		"",
	}, "\n")
	if restartRendered != wantRestart {
		t.Errorf("restart card mismatch.\ngot:\n%s\nwant:\n%s", restartRendered, wantRestart)
	}

	stopCard, err := tool.Review(context.Background(), json.RawMessage(`{"action":"stop","unit":"nginx.service"}`))
	if err != nil {
		t.Fatalf("Review(stop): %v", err)
	}
	if stopCard.Reversibility != approval.Reversible || stopCard.Tier != approval.Tier1 || stopCard.SalientTarget != "nginx.service" {
		t.Errorf("stop card rev=%q tier=%v salient=%q", stopCard.Reversibility, stopCard.Tier, stopCard.SalientTarget)
	}
	if wantCmd := sysBin + " stop --no-pager --no-ask-password -- nginx.service"; stopCard.Command != wantCmd {
		t.Errorf("stop Command = %q, want %q", stopCard.Command, wantCmd)
	}
	stopCardNorm := stopCard
	stopCardNorm.Command = strings.Replace(stopCard.Command, sysBin, "/usr/bin/systemctl", 1)
	stopRendered := approval.FormatCard(approval.Request{
		ID:          "req-stop",
		Card:        stopCardNorm,
		Reason:      "policy setting system.service_changes requires approval",
		GrantDigest: "fedcba9876543210fedcba9876543210fedcba98",
		ExpiresAt:   fixedNow.Add(15 * time.Minute),
	}, approval.FormatOptions{Now: fixedNow, Width: 80})

	wantStop := strings.Join([]string{
		"------------------------------------------------------------------------",
		"APPROVAL REQUIRED  [Tier 1 · Single-use]",
		"------------------------------------------------------------------------",
		"Target:        web-01.internal · unknown env (unverified)",
		"Reversibility: Reversible (can be undone directly)",
		"Undo:          Start the unit again to restore its running state; in-memory",
		"               state and connections are lost",
		"Action:        service_manage — Stop nginx.service (system scope)",
		"Reason:        policy setting system.service_changes requires approval",
		"",
		"Command:",
		"  /usr/bin/systemctl stop --no-pager --no-ask-password -- nginx.service",
		"",
		"Changes:",
		"  1. [service] stop nginx.service",
		"     active (running), enabled -> inactive (dead)",
		"",
		"Effects:",
		"  1. system.service_changes: stop service (system scope) (nginx.service)",
		"",
		"Scope:         Single-use approval. Respond within 15 minutes.",
		"Binds action:  fedcba987654...",
		"------------------------------------------------------------------------",
		"",
	}, "\n")
	if stopRendered != wantStop {
		t.Errorf("stop card mismatch.\ngot:\n%s\nwant:\n%s", stopRendered, wantStop)
	}

	// Verify Tier 2 salient target works when card is escalated (e.g. PROD env).
	prodCard := stopCard
	prodCard.Target.Environment = "prod"
	if got := approval.EffectiveTier(prodCard); got != approval.Tier2 {
		t.Errorf("PROD card EffectiveTier = %v, want Tier2", got)
	}
	if got := approval.SalientTarget(prodCard); got != "nginx.service" {
		t.Errorf("PROD card SalientTarget = %q, want nginx.service", got)
	}
}

func TestServiceManageWindowsRefusal(t *testing.T) {
	tool := newManageTool(t, ServiceManageConfig{
		Policy: policyWithServiceLists(t, nil, nil),
		GOOS:   "windows",
	})
	raw := json.RawMessage(`{"action":"restart","unit":"nginx.service"}`)
	for name, err := range map[string]error{
		"Precheck": tool.Precheck(raw),
		"Review":   func() error { _, e := tool.Review(context.Background(), raw); return e }(),
		"Run":      func() error { _, e := tool.Run(context.Background(), raw); return e }(),
	} {
		if !errors.Is(err, ErrNotApprovable) || !strings.Contains(err.Error(), "unsupported on this OS (windows)") {
			t.Errorf("%s on windows = %v, want ErrNotApprovable unsupported on this OS", name, err)
		}
	}
}

func TestServiceManageDarwinMappingAndAllowlist(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell scripts require POSIX /bin/sh")
	}
	binDir := realTempDir(t)
	logFile := filepath.Join(t.TempDir(), "launchctl.log")
	stateFile := filepath.Join(t.TempDir(), "launchd.state")

	writeFakeBin(t, binDir, "launchctl", `
LOG=`+logFile+`
STATE=`+stateFile+`
if [ "$1" = "print" ]; then
  if [ "$2" = "system/com.example.weird" ]; then
    echo "API_KEY=AKIAABCDEFGHIJKLMNOP unrecognised"
    exit 0
  fi
  st=$(/bin/cat "$STATE" 2>/dev/null || echo "running")
  pid=$(/bin/cat "$STATE.pid" 2>/dev/null || echo 4242)
  printf '%s = {\n\tactive count = 1\n\ttype = LaunchDaemon\n\tstate = %s\n\tprogram = /usr/local/bin/agent\n\targuments = {\n\t\t--token=hunter2\n\t}\n\tenvironment = {\n\t\tAPI_KEY => hunter2\n\t}\n\tpid = %s\n\tlast exit code = 0\n}\n' "$2" "$st" "$pid"
  exit 0
fi
if [ "$1" = "print-disabled" ]; then
  printf '\n\tdisabled services = {\n\t\t"com.apple.ftpd" => disabled\n'
  if [ -f "$STATE.disabled" ]; then printf '\t\t"com.example.agent" => %s\n' "$(/bin/cat "$STATE.disabled")"; fi
  printf '\t}\n'
  exit 0
fi
printf '%s\n' "$*" >> "$LOG"
case "$1" in
  kickstart) echo "running" > "$STATE"; [ "$2" != -k ] || echo $(( $(/bin/cat "$STATE.pid" 2>/dev/null || echo 4242) + 1 )) > "$STATE.pid";;
  kill)      echo "not running" > "$STATE";;
  enable)    [ -f "$STATE.noop" ] || echo "enabled" > "$STATE.disabled";;
  disable)   [ -f "$STATE.noop" ] || echo "disabled" > "$STATE.disabled";;
esac
exit 0
`)

	tool := newManageTool(t, ServiceManageConfig{
		Policy:      policyWithServiceLists(t, nil, nil),
		GOOS:        "darwin",
		TrustedPath: []string{binDir},
	})
	tool.geteuid = func() int { return 0 }
	tool.getuid = func() int { return 501 }

	// reload and daemon-reload must be refused on macOS.
	for _, raw := range []string{`{"action":"reload","unit":"com.example.agent"}`, `{"action":"daemon-reload"}`} {
		if err := tool.Precheck(json.RawMessage(raw)); !errors.Is(err, ErrNotApprovable) || !strings.Contains(err.Error(), "no launchd equivalent") {
			t.Errorf("Precheck(%s) = %v, want no launchd equivalent refusal", raw, err)
		}
	}

	cases := []struct {
		raw      string
		wantArgv string
		wantOut  string
	}{
		{`{"action":"restart","unit":"com.example.agent"}`, "kickstart -k system/com.example.agent", "verified: state=running (pid 4243)"},
		{`{"action":"start","unit":"com.example.agent"}`, "kickstart system/com.example.agent", "verified: state=running (pid 4243)"},
		{`{"action":"stop","unit":"com.example.agent"}`, "kill SIGTERM system/com.example.agent", "verified: state=not running (pid 4243)"},
		{`{"action":"enable","unit":"com.example.agent"}`, "enable system/com.example.agent", "verified: enabled (launchctl print-disabled system)"},
		{`{"action":"disable","unit":"com.example.agent","scope":"user"}`, "disable gui/501/com.example.agent", "verified: disabled (launchctl print-disabled gui/501)"},
		{`{"action":"restart","unit":"com.example.agent","scope":"user"}`, "kickstart -k gui/501/com.example.agent", "verified: state=running (pid 4244)"},
	}
	for _, tc := range cases {
		_ = os.Remove(logFile)
		res, err := tool.Run(context.Background(), json.RawMessage(tc.raw))
		if err != nil {
			t.Fatalf("darwin Run(%s): %v", tc.raw, err)
		}
		got, _ := os.ReadFile(logFile)
		if strings.TrimSpace(string(got)) != tc.wantArgv {
			t.Errorf("darwin Run(%s) argv = %q, want %q", tc.raw, strings.TrimSpace(string(got)), tc.wantArgv)
		}
		if !strings.Contains(res.Output, tc.wantOut) {
			t.Errorf("darwin Run(%s) out = %q, want %q", tc.raw, res.Output, tc.wantOut)
		}
		for _, leak := range []string{"hunter2", "environment", "arguments", "--token"} {
			if strings.Contains(res.Output, leak) {
				t.Errorf("darwin Run(%s) leaked %q:\n%s", tc.raw, leak, res.Output)
			}
		}
	}

	// enable that leaves the override disabled, or records none, is a
	// failed verification, never a claimed success.
	if err := os.WriteFile(stateFile+".disabled", []byte("disabled\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stateFile+".noop", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := tool.Run(context.Background(), json.RawMessage(`{"action":"enable","unit":"com.example.agent"}`))
	if err == nil || !res.Failed || !strings.Contains(err.Error(), "disabled") {
		t.Errorf("enable left disabled: res=%+v err=%v", res, err)
	}
	os.Remove(stateFile + ".disabled")
	res, err = tool.Run(context.Background(), json.RawMessage(`{"action":"enable","unit":"com.example.agent"}`))
	if err == nil || !res.Failed || !strings.Contains(err.Error(), "could not be verified") {
		t.Errorf("enable with no recorded override: res=%+v err=%v", res, err)
	}
	os.Remove(stateFile + ".noop")

	// Unrecognised launchctl print output must fail closed without leaking secrets.
	res, err = tool.Run(context.Background(), json.RawMessage(`{"action":"restart","unit":"com.example.weird"}`))
	if err == nil || !strings.Contains(err.Error(), "unrecognised") || strings.Contains(res.Output, "AKIAABCDEFGHIJKLMNOP") {
		t.Errorf("weird launchctl output: res=%q err=%v, want fail-closed refusal", res.Output, err)
	}
}

func TestServiceManageConstructorAndCommandFailure(t *testing.T) {
	if _, err := NewServiceManage(ServiceManageConfig{TrustedPath: []string{"relative/bin"}}); err == nil {
		t.Error("relative TrustedPath accepted")
	}
	if _, err := (&serviceManageTool{}).Run(context.Background(), json.RawMessage(`{"action":"daemon-reload"}`)); !errors.Is(err, errManageUnbuilt) {
		t.Errorf("unbuilt tool err = %v, want errManageUnbuilt", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	binDir := realTempDir(t)
	writeFakeBin(t, binDir, "systemctl", `if [ "$1" = show ]; then printf 'LoadState=loaded\nActiveState=active\n'; `+fakeUnitID+`; exit 0; fi
echo "Job for broken.service failed." >&2; exit 1`)
	writeFakeBin(t, binDir, "journalctl", `echo "Nov 25 23:01:00 host broken[9]: syntax error in config"`)
	tool := newManageTool(t, ServiceManageConfig{
		Policy:      policyWithServiceLists(t, nil, nil),
		GOOS:        "linux",
		TrustedPath: []string{binDir},
	})
	tool.geteuid = func() int { return 0 }
	res, err := tool.Run(context.Background(), json.RawMessage(`{"action":"restart","unit":"broken.service"}`))
	if err == nil || !strings.Contains(err.Error(), "exited with status 1") {
		t.Fatalf("non-zero systemctl err = %v", err)
	}
	if res.Taint != "service_manage:journal:broken.service" || !strings.Contains(res.Output, "syntax error in config") {
		t.Errorf("non-zero systemctl missing tainted journal tail: taint=%q out=\n%s", res.Taint, res.Output)
	}
}

func TestParseLaunchdDisabled(t *testing.T) {
	out := "\n\tdisabled services = {\n\t\t\"com.apple.ftpd\" => disabled\n\t\t\"com.example.a\" => enabled\n\t\t\"com.example.old\" => true\n\t}\n"
	m, err := parseLaunchdDisabled(out)
	if err != nil || m["com.apple.ftpd"] != "disabled" || m["com.example.a"] != "enabled" || m["com.example.old"] != "disabled" {
		t.Fatalf("parse = %v %v", m, err)
	}
	for _, bad := range []string{
		"", "garbage\n", "\tdisabled services = {\n\t\t\"x.y\" => maybe\n\t}\n",
		"\tdisabled services = {\n\t\t\"x.y\" => enabled\n", // unterminated
		"\tdisabled services = {\n\t\tAPI_KEY=1\n\t}\n",
	} {
		if _, err := parseLaunchdDisabled(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestServiceManageBuiltinRefusalsAndDenyBreadth(t *testing.T) {
	tool := newManageTool(t, ServiceManageConfig{
		Policy: policyWithServiceLists(t, []string{"nginx*", "app*"}, []string{"nginx", "app@.service"}),
		GOOS:   "linux", TrustedPath: []string{t.TempDir()},
	})
	for _, raw := range []string{
		// Deny beats allow, and a bare denied name covers every unit type
		// and a denied template every instance.
		`{"action":"restart","unit":"nginx.service"}`,
		`{"action":"stop","unit":"nginx.socket"}`,
		`{"action":"restart","unit":"app@blue.service"}`,
		// Units whose loss would cut the operator off.
		`{"action":"stop","unit":"NetworkManager.service"}`,
		`{"action":"restart","unit":"systemd-networkd"}`,
		`{"action":"stop","unit":"tailscaled.service"}`,
		`{"action":"start","unit":"ufw.service"}`,
		`{"action":"reload","unit":"firewalld"}`,
		`{"action":"enable","unit":"nftables.service"}`,
		`{"action":"stop","unit":"user@1000.service"}`,
		`{"action":"stop","unit":"getty@tty1.service"}`,
		`{"action":"stop","unit":"multi-user.target"}`,
		`{"action":"restart","unit":"sshd.socket"}`,
		`{"action":"start","unit":"reboot.target"}`,
	} {
		if err := tool.Precheck(json.RawMessage(raw)); !errors.Is(err, ErrNotApprovable) {
			t.Errorf("Precheck(%s) = %v, want refusal", raw, err)
		}
	}
	for _, raw := range []string{`{"action":"restart","unit":"nginx-exporter.service"}`, `{"action":"start","unit":"app.service"}`} {
		if err := tool.Precheck(json.RawMessage(raw)); err != nil {
			t.Errorf("Precheck(%s) = %v, want allowed", raw, err)
		}
	}
}

func TestServiceManageVerificationFailureIsFailed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell scripts require POSIX /bin/sh")
	}
	bin := t.TempDir()
	writeFakeBin(t, bin, "systemctl", `case "$1" in
show) printf 'LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nUnitFileState=enabled\n'; `+fakeUnitID+`;;
esac
exit 0`)
	writeFakeBin(t, bin, "journalctl", `echo "boom"`)
	tool := newManageTool(t, ServiceManageConfig{Policy: policyWithServiceLists(t, nil, nil), GOOS: "linux", TrustedPath: []string{bin}})
	tool.geteuid = func() int { return 0 }
	res, err := tool.Run(context.Background(), json.RawMessage(`{"action":"start","unit":"broken.service"}`))
	if err == nil || !res.Failed || !strings.Contains(res.FailDetail, "verification failed") {
		t.Fatalf("failed verification: res=%+v err=%v", res, err)
	}
}

// A restart of an active unit is verified only by a valid, new
// InvocationID; missing evidence is a failure that says so (Q4).
func TestServiceManageRestartNeedsANewInvocation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell scripts require POSIX /bin/sh")
	}
	idA, idB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for _, c := range []struct{ name, before, after, want string }{
		{"new invocation", idA, idB, ""},
		{"same invocation", idA, idA, "waiting for web.service to become a new process"},
		{"no invocation before", "", idB, "the restart is unverified (inconclusive: systemd reported no InvocationID before the restart)"},
		{"no invocation after", idA, "", "the restart is unverified (inconclusive: systemd reported no InvocationID after the restart)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			bin := t.TempDir()
			marker := filepath.Join(t.TempDir(), "restarted")
			writeFakeBin(t, bin, "systemctl", `case "$1" in
show) inv=`+c.before+`; [ ! -e `+marker+` ] || inv=`+c.after+`
  printf 'LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nUnitFileState=enabled\nInvocationID=%s\n' "$inv"; `+fakeUnitID+`;;
restart) : > `+marker+`;;
esac
exit 0`)
			writeFakeBin(t, bin, "journalctl", `true`)
			// The failing cases are only decided by polls before the
			// deadline, so the deadline grows until a poll has answered.
			growingDeadlines(t, func(deadline time.Duration) bool {
				_ = os.Remove(marker)
				tool := newManageTool(t, ServiceManageConfig{Policy: policyWithServiceLists(t, nil, nil), GOOS: "linux", TrustedPath: []string{bin},
					VerifyTimeout: deadline, VerifyInterval: 20 * time.Millisecond})
				tool.geteuid = func() int { return 0 }
				if c.want == "" {
					tool.verifyTimeout = testDeadline
				}
				res, err := tool.Run(context.Background(), json.RawMessage(`{"action":"restart","unit":"web.service"}`))
				if c.want == "" {
					if err != nil || res.Failed {
						t.Fatalf("verified restart: res=%+v err=%v", res, err)
					}
					return true
				}
				if err == nil || !res.Failed {
					t.Fatalf("res=%+v err=%v, want %q", res, err, c.want)
				}
				if strings.Contains(err.Error(), "last state: systemctl show failed") || strings.Contains(err.Error(), "last state: unknown") {
					return false // no poll answered before the deadline
				}
				if !strings.Contains(res.FailDetail+err.Error(), c.want) {
					t.Fatalf("res=%+v err=%v, want %q", res, err, c.want)
				}
				return true
			})
		})
	}
}

// The verification loop has one hard deadline, probes included.
func TestServiceManageVerifyDeadlineIsHard(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell scripts require POSIX /bin/sh")
	}
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "started")
	// After the start, every state query hangs for an hour. Only a hard
	// deadline that kills the probe lets Run return; a soft one would hold
	// the test until the test binary's timeout, so no clock is read here.
	writeFakeBin(t, bin, "systemctl", `case "$1" in
show) [ ! -e `+marker+` ] || /bin/sleep 3600
  printf 'LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nUnitFileState=enabled\n'; `+fakeUnitID+`;;
start) : > `+marker+`;;
esac
exit 0`)
	writeFakeBin(t, bin, "journalctl", `true`)
	tool := newManageTool(t, ServiceManageConfig{Policy: policyWithServiceLists(t, nil, nil), GOOS: "linux", TrustedPath: []string{bin},
		VerifyTimeout: 300 * time.Millisecond, VerifyInterval: 20 * time.Millisecond})
	tool.geteuid = func() int { return 0 }
	res, err := tool.Run(context.Background(), json.RawMessage(`{"action":"start","unit":"slow.service"}`))
	if err == nil || !res.Failed || !strings.Contains(err.Error(), "timed out after 300ms") {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

// Aliases resolve to the canonical unit before the refusal lists apply;
// masked, static and template units are refused with the reason (M5, Q4).
func TestServiceManageCanonicalIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell scripts require POSIX /bin/sh")
	}
	for _, c := range []struct{ name, unit, action, show, deny, want string }{
		{"alias of sshd", "web.service", "restart", "Id=ssh.service\nNames=ssh.service sshd.service web.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled", "",
			"restart on ssh.service: this unit can cut off access, networking or logging. Change it through an operator session with out-of-band access (web.service is an alias of ssh.service)"},
		{"alias of a denied unit", "frontend.service", "stop", "Id=nginx.service\nNames=nginx.service frontend.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled", "nginx",
			"nginx.service is matched by services.deny (frontend.service is an alias of nginx.service)"},
		{"masked", "app.service", "start", "Id=app.service\nNames=app.service\nLoadState=masked\nActiveState=inactive\nUnitFileState=masked", "",
			"app.service is masked; unmask it in an operator session first"},
		{"static enable", "app.service", "enable", "Id=app.service\nNames=app.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=static", "",
			"app.service is static: it has no [Install] section of its own, so enable would change nothing"},
		{"not found", "nope.service", "start", "Id=nope.service\nNames=nope.service\nLoadState=not-found\nActiveState=inactive", "",
			"nope.service is not loaded (not-found)"},
		{"no identity", "app.service", "start", "LoadState=loaded\nActiveState=inactive", "",
			"could not resolve the unit's identity"},
		{"template", "app@.service", "start", "", "", "app@.service is a template unit; name an instance such as app@NAME.service"},
	} {
		t.Run(c.name, func(t *testing.T) {
			bin := t.TempDir()
			log := filepath.Join(t.TempDir(), "calls")
			writeFakeBin(t, bin, "systemctl", `case "$1" in
show) printf '`+c.show+`\n';;
*) echo "$*" >> `+log+`;;
esac
exit 0`)
			var deny []string
			if c.deny != "" {
				deny = []string{c.deny}
			}
			tool := newManageTool(t, ServiceManageConfig{Policy: policyWithServiceLists(t, nil, deny), GOOS: "linux", TrustedPath: []string{bin}})
			tool.geteuid = func() int { return 0 }
			raw := json.RawMessage(`{"action":"` + c.action + `","unit":"` + c.unit + `"}`)
			_, rerr := tool.Review(t.Context(), raw)
			_, err := tool.Run(t.Context(), raw)
			for _, e := range []error{rerr, err} {
				if e == nil || !strings.Contains(e.Error(), c.want) || !errors.Is(e, ErrNotApprovable) {
					t.Fatalf("got %v, want a refusal containing %q", e, c.want)
				}
			}
			if b, _ := os.ReadFile(log); len(b) > 0 {
				t.Fatalf("a refused unit was changed: %s", b)
			}
		})
	}
	// The card names the canonical unit and the alias it was asked by.
	bin := t.TempDir()
	writeFakeBin(t, bin, "systemctl", `printf 'Id=nginx.service\nNames=nginx.service frontend.service\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n'`)
	tool := newManageTool(t, ServiceManageConfig{Policy: policyWithServiceLists(t, nil, nil), GOOS: "linux", TrustedPath: []string{bin}})
	tool.geteuid = func() int { return 0 }
	card, err := tool.Review(t.Context(), json.RawMessage(`{"action":"reload","unit":"frontend.service"}`))
	if err != nil || card.Changes[0].Subject != "nginx.service" || card.Changes[0].Via != "frontend.service" || !strings.Contains(card.Summary, "an alias of nginx.service") {
		t.Fatalf("alias card = %+v, %v", card, err)
	}
}

// realTempDir is a temp dir spelled without symlinks (macOS /var is
// /private/var), matching the resolved binary paths service_manage runs.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		return real
	}
	return dir
}

// On macOS a restart must change the PID, and a stop must hold: launchd
// relaunches a KeepAlive job right after a kill (Q4).
func TestServiceManageDarwinRestartAndStopEvidence(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell scripts require POSIX /bin/sh")
	}
	for _, c := range []struct{ name, raw, print, want string }{
		{"restart keeps its pid", `{"action":"restart","unit":"com.example.agent"}`,
			`printf '%s = {\n\tstate = running\n\tpid = 4242\n}\n' "$2"`, "waiting for com.example.agent to become a new process"},
		{"stop relaunched by KeepAlive", `{"action":"stop","unit":"com.example.agent"}`,
			`n=$(/bin/cat "$D/n" 2>/dev/null || echo 0); echo $((n+1)) > "$D/n"
if [ "$n" = 1 ]; then printf '%s = {\n\tstate = not running\n}\n' "$2"; else printf '%s = {\n\tstate = running\n\tpid = 5151\n}\n' "$2"; fi`,
			"launchd relaunched com.example.agent after the stop"},
	} {
		t.Run(c.name, func(t *testing.T) {
			bin := realTempDir(t)
			writeFakeBin(t, bin, "launchctl", "D="+bin+"\nif [ \"$1\" = print ]; then\n"+c.print+"\nfi\nexit 0")
			growingDeadlines(t, func(deadline time.Duration) bool {
				_ = os.Remove(filepath.Join(bin, "n"))
				tool := newManageTool(t, ServiceManageConfig{Policy: policyWithServiceLists(t, nil, nil), GOOS: "darwin", TrustedPath: []string{bin},
					VerifyTimeout: deadline, VerifyInterval: 20 * time.Millisecond})
				tool.geteuid = func() int { return 0 }
				res, err := tool.Run(t.Context(), json.RawMessage(c.raw))
				if err == nil || !res.Failed {
					t.Fatalf("res=%+v err=%v, want %q", res, err, c.want)
				}
				if !strings.Contains(err.Error(), c.want) && strings.Contains(err.Error(), "timed out") {
					return false // the deadline expired before the polls that decide it
				}
				if !strings.Contains(err.Error(), c.want) {
					t.Fatalf("res=%+v err=%v, want %q", res, err, c.want)
				}
				return true
			})
		})
	}
}
