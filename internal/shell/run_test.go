// Tests direct pipelines, PATH trust, sandbox degradation, approved shells, SSH, Git, and taint.

package shell

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type recordingSandbox struct {
	available bool
	specs     []sandbox.Spec
	err       error
}

func (s *recordingSandbox) Status() sandbox.Status {
	return sandbox.Status{Available: s.available}
}

func (s *recordingSandbox) Prepare(ctx context.Context, spec sandbox.Spec) (*sandbox.Prepared, error) {
	s.specs = append(s.specs, spec)
	if s.err != nil {
		return nil, s.err
	}
	cmd := exec.CommandContext(ctx, spec.Argv[0], spec.Argv[1:]...)
	cmd.Dir, cmd.Env = spec.Dir, spec.Env
	return &sandbox.Prepared{Cmd: cmd}, nil
}

func approveOnce(digest [32]byte) Approver {
	var spent atomic.Bool
	return func(_ context.Context, d [32]byte) (bool, error) {
		return d == digest && spent.CompareAndSwap(false, true), nil
	}
}

func executionEngine(t *testing.T, required ...string) (*Engine, *recordingSandbox) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("proc.Resolve cannot attest Windows executable ownership")
	}
	for _, binary := range required {
		resolved, err := proc.Resolve(binary)
		if err != nil || !resolved.SystemOwned || filepath.Base(resolved.RealPath) != binary {
			t.Skipf("system-owned %s unavailable: %v", binary, err)
		}
	}
	sb := &recordingSandbox{available: true}
	return &Engine{Options: assessmentOptions(t), Policy: policyFor(t, sp.ProfileReasonable), Sandbox: sb}, sb
}

func TestAutoAllowPipelineNeverExecutesShell(t *testing.T) {
	e, runner := executionEngine(t, "printf", "cat")
	x, err := e.Preflight(`printf '<%s>' 'a b' "a'b" '*.txt' vanished* 'two
lines' | cat`)
	if err != nil || x.NeedsApproval() {
		t.Fatalf("preflight: %+v %v", x.Assessment(), err)
	}
	out, err := x.Run(t.Context(), nil)
	if err != nil || out.Text != "Exit status 0 (pipeline stage statuses: 0, 0)\n<a b><a'b><*.txt><vanished*><two\nlines>" || !out.Confined {
		t.Fatalf("output = %+v, err = %v", out, err)
	}
	if len(runner.specs) != 2 ||
		filepath.Base(runner.specs[0].Argv[0]) != "printf" ||
		filepath.Base(runner.specs[1].Argv[0]) != "cat" {
		t.Fatalf("unexpected sandbox argv: %+v", runner.specs)
	}
	for _, spec := range runner.specs {
		if spec.Tier != sandbox.TierA || !filepath.IsAbs(spec.Argv[0]) || spec.Env == nil {
			t.Fatalf("bad direct-exec launch: %+v", spec)
		}
	}
}

func TestDirectRedirectOrderAndPipeline(t *testing.T) {
	e, _ := executionEngine(t, "cat", "printf")
	for _, tc := range []struct {
		command, want string
		exclude       string
	}{
		{"cat missing 2>&1 | cat", "missing", "stderr:"},
		{"cat missing >/dev/null 2>&1", "Exit status 1\n", "missing"},
		{"cat missing 2>&1 >/dev/null", "missing", "stderr:"},
		{"printf '%s' nope >/dev/null | cat", "Exit status 0 (pipeline stage statuses: 0, 0)\n", "nope"},
	} {
		x, err := e.Preflight(tc.command)
		if err != nil {
			t.Fatal(err)
		}
		out, err := x.Run(t.Context(), nil)
		if err != nil || !strings.Contains(out.Text, tc.want) || strings.Contains(out.Text, tc.exclude) {
			t.Errorf("%q: %+v %v", tc.command, out, err)
		}
	}
}

func TestTrustedPATHRejectsCwdAndEnvironmentShadowing(t *testing.T) {
	e, runner := executionEngine(t, "ls")
	fake := filepath.Join(e.Options.Dir, "ls")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf 'planted'"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", e.Options.Dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, cmd := range []string{"./ls", "'" + fake + "'"} {
		x, err := e.Preflight(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if x.Confined() || !effectsHave(x.Assessment(), sp.SettingReadCommands) ||
			!effectsHave(x.Assessment(), sp.SettingUnknownCommands) {
			t.Fatalf("mismatched executable not escalated: %+v", x.Assessment())
		}
		if _, err := x.Run(t.Context(), nil); !errors.Is(err, ErrApprovalRequired) {
			t.Fatal(err)
		}
	}
	x, err := e.Preflight("ls")
	if err != nil {
		t.Fatal(err)
	}
	out, err := x.Run(t.Context(), nil)
	if err != nil || strings.Contains(out.Text, "planted") || len(runner.specs) != 1 ||
		runner.specs[0].Argv[0] == fake {
		t.Fatalf("planted binary ran: %+v, %v, %+v", out, err, runner.specs)
	}
	trusted, err := proc.LookPath("ls")
	if err != nil {
		t.Fatal(err)
	}
	x, err = e.Preflight("'" + trusted + "'")
	if err != nil || !x.Confined() {
		t.Fatalf("trusted alias %s did not qualify: %+v, %v", trusted, x.Assessment(), err)
	}
}

func TestPreflightRechecksSymlinkTargetsAndExistingParents(t *testing.T) {
	e, _ := executionEngine(t, "cat")
	protectedDir := filepath.Join(e.Options.Home, ".codex")
	if err := os.Mkdir(protectedDir, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(e.Options.Dir, "alias")
	if err := os.Symlink(protectedDir, alias); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"cat alias/missing", "touch alias/new", "cat a*/*.txt"} {
		if strings.Contains(command, "*") {
			if err := os.WriteFile(filepath.Join(protectedDir, "file.txt"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		x, err := e.Preflight(command)
		if !errors.Is(err, ErrDenied) || !effectsHave(x.Assessment(), sp.SettingCredentialAccess) {
			t.Fatalf("%q: %+v %v", command, x.Assessment(), err)
		}
	}
}

func TestSandboxDegradationAndApprovalBoundToMode(t *testing.T) {
	e, runner := executionEngine(t, "printf")
	runner.available = false
	if _, err := e.Preflight("printf ok"); !errors.Is(err, sandbox.ErrUnavailable) {
		t.Fatalf("required sandbox failure: %v", err)
	}
	e.AllowUnconfined = true
	x, err := e.Preflight("printf ok")
	if err != nil || x.Confined() || !x.NeedsApproval() {
		t.Fatalf("preferred sandbox: %+v %v", x, err)
	}
	if _, err := x.Run(t.Context(), nil); !errors.Is(err, ErrApprovalRequired) {
		t.Fatal(err)
	}
	approve := approveOnce(x.Digest())
	out, err := x.Run(t.Context(), approve)
	if err != nil || out.Confined || !strings.HasPrefix(out.Text, "UNCONFINED\n") || !strings.HasSuffix(out.Text, "ok") {
		t.Fatalf("preferred output: %+v %v", out, err)
	}
	if _, err := x.Run(t.Context(), approve); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("reused approval: %v", err)
	}
	runner.available = true
	runner.err = sandbox.ErrUnavailable
	y, err := e.Preflight("printf ok")
	if err != nil || !y.Confined() || x.Digest() == y.Digest() {
		t.Fatalf("digest does not bind confinement: %+v %v", y, err)
	}
	if _, err := y.Run(t.Context(), nil); !errors.Is(err, sandbox.ErrUnavailable) {
		t.Fatalf("preparation failure degraded silently: %v", err)
	}
}

func TestApprovedExactShellBytesAndSudoOnlyThroughProc(t *testing.T) {
	e, runner := executionEngine(t, "printf")
	cmd := "printf '%s' 'a b'; printf '%s' ' c'"
	x, err := e.Preflight(cmd)
	if err != nil || len(x.stages) != 1 || x.mode != approvedShell ||
		x.stages[0].Argv[len(x.stages[0].Argv)-1] != cmd {
		t.Fatalf("approved route: %+v %v", x, err)
	}
	if _, err := x.Run(t.Context(), nil); !errors.Is(err, ErrApprovalRequired) {
		t.Fatal(err)
	}
	y, err := e.Preflight(cmd + " ")
	if err != nil {
		t.Fatal(err)
	}
	permit := approveOnce(x.Digest())
	if _, err := y.Run(t.Context(), permit); !errors.Is(err, ErrApprovalRequired) {
		t.Fatal(err)
	}
	out, err := x.Run(t.Context(), permit)
	if err != nil || !strings.HasSuffix(out.Text, "a b c") || len(runner.specs) != 0 {
		t.Fatalf("approved output: %+v %v", out, err)
	}
	for _, cmd := range []string{"sudo id; true", "sudo id > out", "printf ok | sudo cat", "env sudo id", "busybox su"} {
		if _, err := e.Preflight(cmd); !errors.Is(err, ErrDenied) {
			t.Errorf("privilege wrapper reached a shell for %q: %v", cmd, err)
		}
	}
	if _, err := proc.Resolve("sudo"); err == nil {
		s, err := e.Preflight("sudo id")
		if err != nil || s.mode != approvedSudo || !slices.Contains(s.stages[0].Argv, "-n") ||
			!filepath.IsAbs(s.stages[0].Argv[0]) {
			t.Fatalf("standalone sudo must use proc.SudoArgv: %+v %v", s, err)
		}
	}
}

func TestSSHExecIsPinnedAndNeverConfined(t *testing.T) {
	e, runner := executionEngine(t, "ssh")
	x, err := e.Preflight("ssh -p 2222 edge.test 'uname -a'")
	if err != nil || x.mode != remoteRead || x.Confined() || !x.NeedsApproval() || len(runner.specs) != 0 {
		t.Fatalf("SSH route: %+v %v", x, err)
	}
	want := []string{"-p", "2222", "edge.test", "uname -a"}
	argv := x.stages[0].Argv
	if filepath.Base(argv[0]) != "ssh" || !slices.Contains(argv, "PermitLocalCommand=no") ||
		!slices.Contains(argv, "StrictHostKeyChecking=yes") ||
		!slices.Equal(argv[len(argv)-len(want):], want) {
		t.Fatalf("SSH argv: %q", argv)
	}
	if _, err := x.Run(t.Context(), nil); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("SSH should require Tier 1+ authorization: %v", err)
	}
}

func TestGitHermeticReadsAgainstHostileConfig(t *testing.T) {
	e, _ := executionEngine(t, "git")
	dir := e.Options.Dir
	r, _ := proc.Resolve("git")
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command(r.RealPath, args...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s: %v", args, out, err)
		}
	}
	git("init", "-q")
	git("config", "user.name", "Test")
	git("config", "user.email", "test@example.test")
	source := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(source, []byte("before\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "file.txt")
	git("commit", "-qm", "initial")
	if err := os.WriteFile(source, []byte("after\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "file.txt")
	script, marker := filepath.Join(dir, "hostile-helper"), filepath.Join(dir, "helper-ran")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch '"+marker+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"core.fsmonitor", "core.pager", "diff.external", "gpg.program", "diff.test.textconv"} {
		git("config", key, script)
	}
	git("config", "format.pretty", "format:%G?")
	git("config", "log.showSignature", "true")
	if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.txt diff=test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ command, want string }{
		{"git diff --cached", "+after"},
		{"git log -n 1", "initial"},
		{"git show HEAD", "initial"},
		{"git ls-files", "file.txt"},
	} {
		x, err := e.Preflight(tc.command)
		if err != nil || !x.Confined() {
			t.Fatalf("%q: %+v %v", tc.command, x.Assessment(), err)
		}
		out, err := x.Run(t.Context(), nil)
		if err != nil || out.ExitCode != 0 || !strings.Contains(out.Text, tc.want) {
			t.Fatalf("%q: %+v %v", tc.command, out, err)
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("hostile Git helper executed for %q: %v", tc.command, err)
		}
	}
}

func TestOutputMaskCapAndTaint(t *testing.T) {
	e, _ := executionEngine(t, "cat")
	key := "registered-fixture-4T98bN27"
	secrets.RegisterLiteral(key)
	limit := e.Policy.Int(sp.SettingMaxOutputBytes)
	file := key + "\n" + strings.Repeat("a", limit) + "\n"
	if err := os.WriteFile(filepath.Join(e.Options.Dir, "fixture.log"), []byte(file), 0600); err != nil {
		t.Fatal(err)
	}
	x, err := e.Preflight("cat fixture.log")
	if err != nil {
		t.Fatal(err)
	}
	out, err := x.Run(t.Context(), nil)
	if err != nil || !out.Truncated || len(out.Text) > limit || !strings.Contains(out.Text, "REDACTED") ||
		strings.Contains(out.Text, key) || out.Taint == "" || !strings.Contains(out.Text, "bytes omitted") {
		t.Fatalf("output metadata incomplete: truncated=%v bytes=%d taint=%q err=%v", out.Truncated, len(out.Text), out.Taint, err)
	}
}

func TestRequireApprovalForcesAnApproval(t *testing.T) {
	e, _ := executionEngine(t, "printf")
	x, err := e.Preflight(`printf ok`)
	if err != nil || x.NeedsApproval() {
		t.Fatalf("preflight: %+v %v", x.Assessment(), err)
	}
	x.RequireApproval()
	if !x.NeedsApproval() {
		t.Fatal("RequireApproval did not require an approval")
	}
	if _, err := x.Run(t.Context(), nil); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("forced execution ran without an approval: %v", err)
	}
	if _, err := x.Run(t.Context(), approveOnce([32]byte{1})); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("forced execution ran on a mismatched approval: %v", err)
	}
	if out, err := x.Run(t.Context(), approveOnce(x.Digest())); err != nil || !strings.HasSuffix(out.Text, "ok") {
		t.Fatalf("forced execution with its approval: %+v %v", out, err)
	}
}

func TestRunReportsFailedExecutions(t *testing.T) {
	e, _ := executionEngine(t, "sleep")
	s := sp.DefaultSelection()
	if err := s.SetOverride(sp.SettingTimeoutSeconds, "1"); err != nil {
		t.Fatal(err)
	}
	p, err := sp.Resolve(s)
	if err != nil {
		t.Fatal(err)
	}
	e.Policy = p
	x, err := e.Preflight(`sleep 5`)
	if err != nil || !x.NeedsApproval() {
		t.Fatalf("preflight: %+v %v", x.Assessment(), err)
	}
	out, err := x.Run(t.Context(), approveOnce(x.Digest()))
	if !errors.Is(err, context.DeadlineExceeded) || !out.Failed || !strings.HasPrefix(out.FailDetail, "timed out") {
		t.Fatalf("timeout: %+v %v", out, err)
	}
	x, err = e.Preflight(`sleep 5`)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	out, err = x.Run(ctx, func(context.Context, [32]byte) (bool, error) { return true, nil })
	if err == nil || !out.Failed {
		t.Fatalf("canceled: %+v %v", out, err)
	}
}

func TestOutputTaintRule(t *testing.T) {
	e, _ := executionEngine(t, "cat", "uname", "ls")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory")
	}
	if PathTaint(filepath.Join(home, "notes.txt")) != "" {
		t.Skip("home directory is under a taint location")
	}
	for _, tc := range []struct {
		command string
		tainted bool
	}{
		{"uname -a", false},
		{"ls " + home, false},
		{"cat /var/log/system.log", true},
		{"ls /tmp", true},
	} {
		x, err := e.Preflight(tc.command)
		if err != nil {
			t.Fatalf("%q: %v", tc.command, err)
		}
		if got := x.outputTaint(); (got != "") != tc.tainted {
			t.Errorf("%q: taint %q, want tainted=%v", tc.command, got, tc.tainted)
		}
	}

}

func TestPathTaintTable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the table uses POSIX paths")
	}
	for path, want := range map[string]string{
		"/var/log/syslog":             TaintLog,
		"/private/var/log/system.log": TaintLog,
		"/Library/Logs/x":             TaintLog,
		"/srv/app/current.log":        TaintLog,
		"/srv/app/current.log.1":      TaintLog,
		"/srv/app/current.log.gz":     TaintLog,
		"/opt/logs/x":                 TaintLog,
		"/tmp/upload":                 TaintTemp,
		"/var/tmp/x":                  TaintTemp,
		"/dev/shm/x":                  TaintTemp,
		"/private/tmp/x":              TaintTemp,
		"/etc/hosts":                  "",
		"/srv/app/config.yaml":        "",
		"/srv/app/catalog":            "",
		"relative.log":                "",
	} {
		if got := PathTaint(path, "/opt/logs"); got != want {
			t.Errorf("PathTaint(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestPathTaintChecksTempDirectoryPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix directory permission bits")
	}
	dir, err := os.MkdirTemp(".", ".taint-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	root, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", root)
	if got := PathTaint(filepath.Join(root, "note.txt")); got != "" {
		t.Errorf("private per-user temp directory taints: %q", got)
	}
	if err := os.Chmod(root, 0o770); err != nil {
		t.Fatal(err)
	}
	if got := PathTaint(filepath.Join(root, "note.txt")); got != TaintTemp {
		t.Errorf("group-writable OS temp directory taint = %q, want %q", got, TaintTemp)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", filepath.Join(root, "unused"))
	for name, mode := range map[string]os.FileMode{
		"public": 0o777,
		"sticky": 0o755 | os.ModeSticky,
	} {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if got := PathTaint(filepath.Join(dir, "nested", "note.txt")); got != TaintTemp {
			t.Errorf("%s directory taint = %q, want %q", name, got, TaintTemp)
		}
	}
}

func TestApprovedShellOutputTaint(t *testing.T) {
	e, _ := executionEngine(t, "cat", "ssh")
	dir, err := os.MkdirTemp(".", ".shell-taint-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	e.Options.Dir = dir
	t.Setenv("TMPDIR", dir)
	shared := filepath.Join(dir, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		command, taintPrefix string
	}{
		{"touch x", ""},
		{"cat note.txt; printf done", "shell:approved"},
		{"ls /tmp; printf done", "shell:temp:"},
		{"cat shared/note.txt; printf done", "shell:temp:"},
		{"touch app.log", ""},
		{"rm app.log", ""},
		{"curl https://example.invalid", "shell:approved"},
		{"ssh edge.test uname", "shell:ssh:edge.test"},
		{"ssh edge.test 'uname; id'", "shell:ssh:edge.test"},
		{"cvke-unknown-test-command", "shell:approved"},
		{"sh -c 'printf done'", "shell:approved"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			x, err := e.Preflight(tc.command)
			if err != nil || !x.NeedsApproval() {
				t.Fatalf("expected approved route: %+v %v", x.Assessment(), err)
			}
			got := x.outputTaint()
			if (tc.taintPrefix == "" && got != "") || !strings.HasPrefix(got, tc.taintPrefix) {
				t.Errorf("taint %q, want prefix %q; effects %+v", got, tc.taintPrefix, x.assessment.Effects)
			}
		})
	}
}

func TestRedirectedReadersKeepTheirTaint(t *testing.T) {
	e, _ := executionEngine(t, "cat")
	for _, command := range []string{"journalctl -n 20 2>> ./err", "crontab -l 2>> ./err", "cat /etc/hosts 2>> ./err"} {
		a := AssessShellCommand(command, e.Policy, e.Options)
		if a.localMutationFloor {
			t.Errorf("%q: a command that prints input got the local-write floor: %+v", command, a.Effects)
		}
		name, _, _ := strings.Cut(command, " ")
		if _, err := proc.Resolve(name); err != nil {
			continue
		}
		x, err := e.Preflight(command)
		if err != nil || !x.NeedsApproval() {
			t.Fatalf("%q: preflight %+v %v", command, x.Assessment(), err)
		}
		if got := x.OutputTaint(); got == "" {
			t.Errorf("%q returns third-party text untainted; effects %+v", command, x.assessment.Effects)
		}
	}
	for _, command := range []string{"touch app.log", "rm app.log", "mkdir -p logs/app.log", "truncate -s 0 app.log"} {
		a := AssessShellCommand(command, e.Policy, e.Options)
		for operand, use := range a.pathUse {
			if use != pathWrite {
				t.Errorf("%q: operand %s recorded as read (%d)", command, operand, use)
			}
		}
	}
}

func TestPrivateTempMutationAndTaint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix ownership and permission checks")
	}
	temp := t.TempDir()
	if err := os.Chmod(temp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", temp)
	real, err := filepath.EvalSymlinks(temp)
	if err != nil {
		t.Fatal(err)
	}
	owned := filepath.Join(real, "operator.txt")
	if CriticalMutation(owned, "") || PathTaint(owned) != "" {
		t.Fatalf("private temp overrides did not apply to %s (taint %s)", owned, PathTaint(owned))
	}
	if runtime.GOOS == "darwin" && keyUnder(real, "/var") && !criticalMutation(owned, "", false) {
		t.Fatal("the local temp exception applied to a remote path")
	}
	if !CriticalMutation(filepath.Join(real, "*"), "") || !CriticalMutation("/var/lib/fixture", "") {
		t.Fatal("an unstable or critical path lost its approval floor")
	}
}

func TestPreflightRefusesWritesResolvingToStartupFiles(t *testing.T) {
	e, _ := executionEngine(t, "cat")
	units := filepath.Join(e.Options.Home, ".config", "systemd", "user")
	if err := os.MkdirAll(units, 0o700); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(units, "app.service")
	if err := os.WriteFile(unit, []byte("[Service]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(unit, filepath.Join(e.Options.Dir, "unit")); err != nil {
		t.Fatal(err)
	}
	x, err := e.Preflight("cat unit")
	if err != nil || effectsHave(x.Assessment(), sp.SettingCredentialAccess) {
		t.Fatalf("read of a unit through a link: %+v %v", x.Assessment(), err)
	}
	x, err = e.Preflight("touch unit")
	if !errors.Is(err, ErrDenied) || !effectsHave(x.Assessment(), sp.SettingCredentialAccess) {
		t.Fatalf("write of a unit through a link: %+v %v", x.Assessment(), err)
	}
}

func TestEchoRedirectsAreClassifiedAndWriteOnlyTargetsDoNotTaint(t *testing.T) {
	e, _ := executionEngine(t, "cat", "echo")
	p := e.Policy
	if a := AssessShellCommand("echo hello world", p, e.Options); a.Plan == nil || a.Decision != sp.DecisionAllow {
		t.Fatalf("echo is not a direct read: %+v", a)
	}
	if a := AssessShellCommand("echo -e 'a\\tb'", p, e.Options); !slices.ContainsFunc(a.Effects, func(e sp.Effect) bool {
		return e.Setting == sp.SettingUnknownCommands && strings.Contains(e.Detail, "unclassified")
	}) {
		t.Fatalf("echo -e classified: %+v", a.Effects)
	}
	for _, command := range []string{"echo A >> notes.log", "printf '%s\\n' A > notes.log", "echo -n A 2>/dev/null >> notes.log"} {
		a := AssessShellCommand(command, p, e.Options)
		if !a.localMutationFloor || slices.ContainsFunc(a.Effects, func(e sp.Effect) bool { return strings.Contains(e.Detail, "unclassified") }) {
			t.Errorf("%q: not a classified local mutation: %+v", command, a.Effects)
		}
		x, err := e.Preflight(command)
		if err != nil || !x.NeedsApproval() {
			t.Fatalf("%q: preflight %v", command, err)
		}
		if taint := x.OutputTaint(); taint != "" {
			t.Errorf("%q taints its output %q although it returns no file content", command, taint)
		}
	}
	if err := os.WriteFile(filepath.Join(e.Options.Dir, "notes.log"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"cat notes.log", "cat notes.log >> copy.txt", "tee -a notes.log < notes.log"} {
		x, err := e.Preflight(command)
		if err != nil {
			t.Fatalf("%q: preflight %v", command, err)
		}
		if taint := x.OutputTaint(); !strings.HasPrefix(taint, "shell:log:") {
			t.Errorf("%q reads a log but its output taint is %q", command, taint)
		}
	}
	x, err := e.Preflight("echo A >> \"$TARGET\"")
	if err == nil && x.NeedsApproval() && x.OutputTaint() == "" {
		t.Error("an approved write to a run-time target does not taint")
	}
}

func TestResolveMissingAcceptsBothSeparators(t *testing.T) {
	dir := realTempDir(t)
	for _, rest := range []string{"sub/dir/x", filepath.Join("sub", "dir", "x"), "sub/dir/x/"} {
		parent, suffix, err := resolveMissing(dir + string(filepath.Separator) + rest)
		if err != nil || parent != dir || !slices.Equal(suffix, []string{"sub", "dir", "x"}) {
			t.Errorf("%q: %q %q %v", rest, parent, suffix, err)
		}
	}
}

func TestHardLinkedCommandNeedsSystemOwner(t *testing.T) {
	e, _ := executionEngine(t, "ls")
	tool := filepath.Join(realTempDir(t), "ls")
	if err := os.WriteFile(tool, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(tool, tool+"-twin"); err != nil {
		t.Skip(err)
	}
	unverified := func(command string, owned bool) bool {
		t.Helper()
		e.Resolve = func(name string) (proc.Resolved, error) {
			if name == tool {
				return proc.Resolved{Path: tool, RealPath: tool, SystemOwned: owned}, nil
			}
			return proc.Resolve(name)
		}
		x, err := e.Preflight(command)
		if err != nil {
			t.Fatalf("%q: %v", command, err)
		}
		return slices.ContainsFunc(x.Assessment().Effects, func(effect sp.Effect) bool {
			return effect.Detail == errUnverifiable.Error() && effect.Target == tool
		})
	}
	quoted := "'" + tool + "'"
	if unverified(quoted, true) {
		t.Error("a system command with several hard links was not verified")
	}
	if !unverified(quoted, false) {
		t.Error("a hard-linked command nobody vouches for was accepted")
	}
	for _, command := range []string{
		"cat " + quoted,
		quoted + " " + quoted,
		quoted + "; cat " + quoted,
		"cat " + quoted + "; " + quoted,
		quoted + " > " + quoted,
		quoted + "; rm " + quoted,
	} {
		if !unverified(command, true) {
			t.Errorf("%q: a hard-linked operand was accepted", command)
		}
	}
}

func TestHardLinkedOperandNamedLikeCommand(t *testing.T) {
	for _, profile := range []sp.Profile{sp.ProfileReasonable, sp.ProfileAuto} {
		for _, command := range []string{"cat cat", "cat head | head", "tail tail", "ls; cat ls", "cp cp out.txt"} {
			e, _ := executionEngine(t, "cat", "head", "tail", "ls", "cp")
			e.Policy = policyFor(t, profile)
			secret := filepath.Join(e.Options.Home, ".ssh", "id_rsa")
			if err := os.MkdirAll(filepath.Dir(secret), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"cat", "head", "tail", "ls", "cp"} {
				if err := os.Link(secret, filepath.Join(e.Options.Dir, name)); err != nil {
					t.Skip(err)
				}
			}
			x, err := e.Preflight(command)
			if err != nil {
				t.Fatalf("%q: %v", command, err)
			}
			if !slices.ContainsFunc(x.Assessment().Effects, func(effect sp.Effect) bool {
				return effect.Detail == errUnverifiable.Error()
			}) {
				t.Errorf("%s %q: a hard-linked operand was accepted", profile, command)
			}
			if profile == sp.ProfileReasonable && !x.NeedsApproval() {
				t.Errorf("%q runs without approval", command)
			}
		}
	}
}
