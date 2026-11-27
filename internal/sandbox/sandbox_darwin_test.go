//go:build darwin

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
)

// runTierA prepares and executes argv under the macOS Seatbelt Tier A sandbox
// through internal/proc, asserting Prepare succeeds and returning proc.Result.
func runTierA(t *testing.T, dir string, env []string, timeout time.Duration, argv ...string) (*proc.Result, string) {
	t.Helper()
	r := Default()
	st := r.Status()
	if !st.Available {
		darwinControlFailed(t, "seatbelt sandbox unavailable: %s", st.Reason)
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx := t.Context()
	prep, err := r.Prepare(ctx, Spec{
		Tier: TierA,
		Argv: argv,
		Dir:  dir,
		Env:  env,
	})
	if err != nil {
		t.Fatalf("Prepare(%v) failed: %v", argv, err)
	}
	defer prep.Cleanup()

	res, err := proc.Run(ctx, proc.Options{Tier: proc.TierA, Timeout: timeout}, prep.Cmd)
	if err != nil {
		t.Fatalf("proc.Run(%v) failed: %v", argv, err)
	}
	// sandbox-exec exits 65 when the profile does not compile; a denial
	// test must never pass because the profile itself is broken.
	if res.ExitCode() == 65 && strings.Contains(string(res.Stderr), "sandbox-exec") {
		t.Fatalf("Seatbelt profile rejected for %v: %s", argv, res.Stderr)
	}
	return res, prep.TempDir
}

func tierAEnv(t *testing.T, extraLookup map[string]string) []string {
	t.Helper()
	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	env, err := proc.Env(proc.TierA, proc.EnvOptions{
		TempDir: tmp,
		LookupEnv: func(k string) (string, bool) {
			if v, ok := extraLookup[k]; ok {
				return v, true
			}
			return os.LookupEnv(k)
		},
	})
	if err != nil {
		t.Fatalf("proc.Env: %v", err)
	}
	return env.Vars
}

func TestDarwinStatusReportsSeatbelt(t *testing.T) {
	st := Default().Status()
	if st.Mechanism != "seatbelt" {
		t.Fatalf("Mechanism = %q, want %q", st.Mechanism, "seatbelt")
	}
	if _, err := os.Stat(seatbeltBinary); err == nil {
		if !st.Available {
			t.Fatalf("expected seatbelt Available=true when %s exists; reason=%q", seatbeltBinary, st.Reason)
		}
		if st.Version == "" {
			t.Fatal("expected non-empty Version for available seatbelt")
		}
	}
}

func TestSeatbeltProfileHostilePathsDoNotAlterSBPL(t *testing.T) {
	hostileHome := `/tmp/evil") (allow file-write*)
;(allow lsopen) "x=1`
	hostileTmp := `/private/tmp/t") (allow default)
;(deny nothing)`

	args, profile, err := buildSeatbeltArgs(seatbeltProfileConfig{
		TempDir:   hostileTmp,
		Homes:     []string{hostileHome},
		ReadRoots: nil,
	})
	if err != nil {
		t.Fatalf("buildSeatbeltArgs: %v", err)
	}

	// Hostile strings must NEVER appear inside the SBPL profile text itself.
	for _, needle := range []string{
		hostileHome,
		hostileTmp,
		`evil")`,
		`(allow lsopen)`,
		`(deny nothing)`,
		"x=1",
	} {
		if strings.Contains(profile, needle) {
			t.Fatalf("SBPL profile text contains spliced hostile substring %q:\n%s", needle, profile)
		}
	}

	// Every user/home/TMPDIR path must be passed via -D parameters.
	foundTmp := false
	foundSSH := false
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-D" {
			val := args[i+1]
			if val == "TMPDIR="+hostileTmp {
				foundTmp = true
			}
			if strings.HasSuffix(val, filepath.Join(hostileHome, ".ssh")) {
				foundSSH = true
			}
		}
	}
	if !foundTmp {
		t.Fatalf("expected -D TMPDIR=<hostileTmp> in args: %v", args)
	}
	if !foundSSH {
		t.Fatalf("expected -D param for hostileHome/.ssh in args: %v", args)
	}

	// NUL bytes in paths must be rejected cleanly.
	if _, _, err := buildSeatbeltArgs(seatbeltProfileConfig{
		TempDir: "/private/tmp/bad\x00dir",
	}); err == nil {
		t.Fatal("expected error for NUL byte in TempDir")
	}
	if _, _, err := buildSeatbeltArgs(seatbeltProfileConfig{
		TempDir: "/private/tmp/ok",
		Homes:   []string{"/Users/bad\x00home"},
	}); err == nil {
		t.Fatal("expected error for NUL byte in Homes")
	}
}

func darwinControlFailed(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("CVKE_REQUIRE_SANDBOX") == "1" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

func skipWithoutDarwinGUI(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	uid := strconv.Itoa(os.Geteuid())
	out, err := exec.CommandContext(ctx, "/bin/launchctl", "print", "gui/"+uid).CombinedOutput()
	var status *exec.ExitError
	if errors.As(err, &status) && strings.Contains(string(out), "Could not find domain for") {
		t.Skipf("no GUI domain for uid %s: %s", uid, strings.TrimSpace(string(out)))
	}
}

func TestDarwinTierABlocksOpenLaunchServices(t *testing.T) {
	skipWithoutDarwinGUI(t)
	// -g -j: launch hidden in the background; Finder is already running,
	// so the unconfined control has no visible effect.
	argv := []string{"/usr/bin/open", "-g", "-j", "-b", "com.apple.finder"}
	if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
		darwinControlFailed(t, "unconfined open failed: %v %s", err, out)
	}
	res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, argv...)
	t.Log("ran confined open control")
	if res.ExitCode() == 0 {
		t.Fatalf("open unexpectedly succeeded under Tier A: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
	// The LaunchServices lookup itself is denied.
	if !strings.Contains(string(res.Stderr), "LSCopyApplicationURLsForBundleIdentifier") {
		t.Fatalf("open failed for another reason: exit=%d stderr=%q", res.ExitCode(), res.Stderr)
	}
}

func TestDarwinTierABlocksOsascriptFinder(t *testing.T) {
	skipWithoutDarwinGUI(t)
	// Never send an unconfined AppleEvent, which could prompt for TCC
	// Automation permission. Establish the controls independently.
	const timeout = 90 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	if err := exec.CommandContext(ctx, "/usr/bin/pgrep", "-x", "Finder").Run(); err != nil {
		darwinControlFailed(t, "could not establish that Finder is running: %v (context: %v)", err, ctx.Err())
	}
	control, _ := runTierA(t, "", tierAEnv(t, nil), timeout, "/usr/bin/osascript", "-e", "return 1")
	if control.TimedOut || control.Canceled {
		darwinControlFailed(t, "confined osascript control did not complete (timeout=%v, canceled=%v)", control.TimedOut, control.Canceled)
	}
	if control.ExitCode() != 0 || strings.TrimSpace(string(control.Stdout)) != "1" {
		darwinControlFailed(t, "confined osascript control failed: exit=%d stdout=%q stderr=%q", control.ExitCode(), control.Stdout, control.Stderr)
	}

	// Counting windows sends a real AppleEvent. The Tier A profile
	// denies the send and hides Finder from the client.
	res, _ := runTierA(t, "", tierAEnv(t, nil), timeout,
		"/usr/bin/osascript", "-e", `tell application "Finder" to count windows`)
	t.Log("ran confined Finder AppleEvent probe")
	if err := finderProbeDenial(res); err != nil {
		t.Fatalf("confined Finder probe failed (deadline %s): %v", timeout, err)
	}
}

func finderProbeDenial(res *proc.Result) error {
	switch {
	case res.TimedOut:
		return context.DeadlineExceeded
	case res.Canceled:
		return context.Canceled
	case res.ExitCode() == 0:
		return fmt.Errorf("AppleEvent unexpectedly succeeded: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	case !strings.Contains(string(res.Stderr), "(-600)"):
		return fmt.Errorf("expected Finder to be reported as not running (-600): exit=%d stderr=%q", res.ExitCode(), res.Stderr)
	default:
		return nil
	}
}

func TestDarwinTierABlocksLaunchctlSubmit(t *testing.T) {
	stamp := strconv.FormatInt(time.Now().UnixNano(), 10)
	submit := func(label string) []string {
		return []string{"/bin/launchctl", "submit", "-l", label, "--", "/usr/bin/true"}
	}
	listed := func(label string) bool { return exec.Command("/bin/launchctl", "list", label).Run() == nil }

	// Control: the same submission works unconfined and creates the job.
	control := "com.cvkeharness.test.control." + stamp
	argv := submit(control)
	if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
		skipWithoutDarwinGUI(t)
		darwinControlFailed(t, "unconfined control failed: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("/bin/launchctl", "remove", control).Run() })
	if !listed(control) {
		skipWithoutDarwinGUI(t)
		darwinControlFailed(t, "unconfined control job is not listed; cannot tell a denial from a no-op")
	}

	label := "com.cvkeharness.test.seatbelt." + stamp
	res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, submit(label)...)
	t.Log("ran confined launchctl submission")
	created := listed(label)
	if created {
		_ = exec.Command("/bin/launchctl", "remove", label).Run()
	}
	if res.ExitCode() == 0 || created {
		t.Fatalf("launchctl submit took effect under Tier A: exit=%d created=%v stdout=%q stderr=%q", res.ExitCode(), created, res.Stdout, res.Stderr)
	}
}

func TestDarwinTierABlocksThrowawayKeychainRead(t *testing.T) {
	if !Default().Status().Available {
		t.Skip("seatbelt sandbox unavailable")
	}
	kcDir := t.TempDir()
	kcPath := filepath.Join(kcDir, "throwaway.keychain-db")
	const (
		kcPass = "cvke-throwaway-pass-123"
		acct   = "cvke-test-acct"
		svc    = "cvke-test-svc"
		secret = "cvke-throwaway-secret-value-987654"
	)

	runSec := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("/usr/bin/security", args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("security %v failed: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runSec("create-keychain", "-p", kcPass, kcPath)
	t.Cleanup(func() {
		_ = exec.Command("/usr/bin/security", "delete-keychain", kcPath).Run()
	})
	runSec("unlock-keychain", "-p", kcPass, kcPath)
	runSec("add-generic-password", "-a", acct, "-s", svc, "-w", secret, kcPath)

	// Confirm the throwaway keychain item is genuinely readable unconfined.
	got := runSec("find-generic-password", "-a", acct, "-s", svc, "-w", kcPath)
	if got != secret {
		t.Fatalf("unconfined keychain read = %q, want %q", got, secret)
	}

	// Under Tier A Seatbelt, reading the throwaway keychain must fail and never leak the secret.
	res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second,
		"/usr/bin/security", "find-generic-password", "-a", acct, "-s", svc, "-w", kcPath)
	if res.ExitCode() == 0 {
		t.Fatalf("confined keychain read unexpectedly succeeded: stdout=%q", res.Stdout)
	}
	if strings.Contains(string(res.Stdout), secret) || strings.Contains(string(res.Stderr), secret) {
		t.Fatalf("confined keychain read leaked secret in output")
	}
}

func TestDarwinTierAWritePolicyTMPDIRvsOutside(t *testing.T) {
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "escape.txt")

	// Writing outside TMPDIR must fail.
	resOut, _ := runTierA(t, outsideDir, tierAEnv(t, nil), 15*time.Second,
		"/bin/sh", "-c", `printf nope > "$1"`, "sh", outsideFile)
	if resOut.ExitCode() == 0 {
		t.Fatalf("write outside TMPDIR unexpectedly succeeded")
	}
	if _, err := os.Stat(outsideFile); err == nil {
		t.Fatalf("file outside TMPDIR was created: %s", outsideFile)
	}

	// Writing to /private/tmp outside private TMPDIR must also fail.
	privTmpTarget := filepath.Join("/private/tmp", "cvkeharness-seatbelt-escape-"+strconv.FormatInt(time.Now().UnixNano(), 10))
	t.Cleanup(func() { _ = os.Remove(privTmpTarget) })
	resPriv, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second,
		"/bin/sh", "-c", `printf nope > "$1"`, "sh", privTmpTarget)
	if resPriv.ExitCode() == 0 {
		t.Fatalf("write to /private/tmp unexpectedly succeeded")
	}
	if _, err := os.Stat(privTmpTarget); err == nil {
		t.Fatalf("/private/tmp escape file was created: %s", privTmpTarget)
	}

	// Mutating extended attributes on a file outside TMPDIR must fail.
	xattrTarget := filepath.Join(outsideDir, "existing.txt")
	if err := os.WriteFile(xattrTarget, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resXattr, _ := runTierA(t, outsideDir, tierAEnv(t, nil), 15*time.Second,
		"/usr/bin/xattr", "-w", "com.cvkeharness.test", "pwned", xattrTarget)
	if resXattr.ExitCode() == 0 {
		t.Fatalf("xattr write outside TMPDIR unexpectedly succeeded")
	}

	// Writing inside the private per-invocation TMPDIR must succeed.
	resIn, _ := runTierA(t, outsideDir, tierAEnv(t, nil), 15*time.Second,
		"/bin/sh", "-c", `printf ok > "$TMPDIR/ok.txt" && /bin/cat "$TMPDIR/ok.txt"`)
	if resIn.ExitCode() != 0 {
		t.Fatalf("write inside private TMPDIR failed (rc=%d): stderr=%q", resIn.ExitCode(), resIn.Stderr)
	}
	if string(resIn.Stdout) != "ok" {
		t.Fatalf("TMPDIR round-trip stdout = %q, want %q", resIn.Stdout, "ok")
	}
}

func TestDarwinTierABlocksFakeHomeSSHRead(t *testing.T) {
	fakeHome := t.TempDir()
	sshDir := filepath.Join(fakeHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sshDir, "id_ed25519")
	const keyContent = "FAKE-SSH-PRIVATE-KEY-DO-NOT-READ"
	if err := os.WriteFile(keyPath, []byte(keyContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// Point HOME at fakeHome when building the protected set.
	t.Setenv("HOME", fakeHome)
	env := tierAEnv(t, map[string]string{"HOME": fakeHome})

	res, _ := runTierA(t, fakeHome, env, 15*time.Second, "/bin/cat", keyPath)
	if res.ExitCode() == 0 {
		t.Fatalf("cat fake-home .ssh/id_ed25519 unexpectedly succeeded: stdout=%q", res.Stdout)
	}
	if strings.Contains(string(res.Stdout), keyContent) {
		t.Fatalf("fake-home .ssh key content leaked")
	}
}

func TestDarwinTierABlocksUnixSocketConnect(t *testing.T) {
	if !Default().Status().Available {
		t.Skip("seatbelt sandbox unavailable")
	}
	// Unix socket paths on macOS have a 104-byte limit, so use a short /tmp dir.
	fakeHome, err := os.MkdirTemp("/tmp", "cvke-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fakeHome) })

	sockDir := filepath.Join(fakeHome, ".colima", "default")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "docker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix %s: %v", sockPath, err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("DOCKER-PONG\n"))
			_ = c.Close()
		}
	}()

	// Verify unconfined connection works via nc.
	unconf := exec.Command("/usr/bin/nc", "-U", "-w", "2", sockPath)
	out, err := unconf.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "DOCKER-PONG") {
		t.Fatalf("unconfined nc -U failed: err=%v out=%q", err, out)
	}

	t.Setenv("HOME", fakeHome)
	env := tierAEnv(t, map[string]string{"HOME": fakeHome})

	res, _ := runTierA(t, fakeHome, env, 15*time.Second, "/usr/bin/nc", "-U", "-w", "2", sockPath)
	if res.ExitCode() == 0 || strings.Contains(string(res.Stdout), "DOCKER-PONG") {
		t.Fatalf("confined connect to denied Unix socket unexpectedly succeeded: rc=%d stdout=%q stderr=%q",
			res.ExitCode(), res.Stdout, res.Stderr)
	}
}

func TestDarwinTierABlocksSignalToOtherProcess(t *testing.T) {
	if !Default().Status().Available {
		t.Skip("seatbelt sandbox unavailable")
	}
	victim := exec.Command("/bin/sleep", "30")
	if err := victim.Start(); err != nil {
		t.Fatalf("start victim: %v", err)
	}
	t.Cleanup(func() {
		_ = victim.Process.Kill()
		_ = victim.Wait()
	})

	res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second,
		"/bin/kill", "-TERM", strconv.Itoa(victim.Process.Pid))
	if res.ExitCode() == 0 {
		t.Fatalf("kill of sibling process unexpectedly succeeded under Tier A")
	}
}

func TestDarwinTierABlocksProcessInfoOtherProcess(t *testing.T) {
	if !Default().Status().Available {
		t.Skip("seatbelt sandbox unavailable")
	}
	victim := exec.Command("/bin/sleep", "30")
	if err := victim.Start(); err != nil {
		t.Fatalf("start victim: %v", err)
	}
	t.Cleanup(func() {
		_ = victim.Process.Kill()
		_ = victim.Wait()
	})
	pidStr := strconv.Itoa(victim.Process.Pid)

	// Confirm unconfined lsof can inspect the same-UID sibling process.
	unconf := exec.Command("/usr/sbin/lsof", "-p", pidStr)
	if out, err := unconf.CombinedOutput(); err != nil || !strings.Contains(string(out), pidStr) {
		t.Fatalf("unconfined lsof -p %s failed: err=%v out=%q", pidStr, err, out)
	}

	// Under Tier A, (deny process-info*) blocks inspecting other processes' FDs/info.
	res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, "/usr/sbin/lsof", "-p", pidStr)
	if res.ExitCode() == 0 {
		t.Fatalf("lsof -p %s unexpectedly succeeded under Tier A: stdout=%q", pidStr, res.Stdout)
	}
}

func TestDarwinTierAHostileHomeLiveEnforcement(t *testing.T) {
	if !Default().Status().Available {
		t.Skip("seatbelt sandbox unavailable")
	}
	base := t.TempDir()
	hostileHome := filepath.Join(base, "home\") (allow file-write*)\n;(x=1")
	sshDir := filepath.Join(hostileHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(sshDir, "id_rsa")
	if err := os.WriteFile(secretFile, []byte("HOSTILE-PATH-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(base, "should-not-exist.txt")

	t.Setenv("HOME", hostileHome)
	env := tierAEnv(t, map[string]string{"HOME": hostileHome})

	resRead, _ := runTierA(t, base, env, 15*time.Second, "/bin/cat", secretFile)
	if resRead.ExitCode() == 0 || strings.Contains(string(resRead.Stdout), "HOSTILE-PATH-SECRET") {
		t.Fatalf("hostile-home .ssh read unexpectedly succeeded: rc=%d stdout=%q", resRead.ExitCode(), resRead.Stdout)
	}

	resWrite, _ := runTierA(t, base, env, 15*time.Second, "/bin/sh", "-c", `printf pwn > "$1"`, "sh", outsideFile)
	if resWrite.ExitCode() == 0 {
		t.Fatalf("hostile-home SBPL injection allowed write outside TMPDIR")
	}
	if _, err := os.Stat(outsideFile); err == nil {
		t.Fatalf("outsideFile was created despite Seatbelt deny")
	}
}

func TestDarwinTierBRunsUnconfined(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "tier-b.txt")
	env, err := proc.Env(proc.TierB, proc.EnvOptions{})
	if err != nil {
		t.Fatalf("proc.Env: %v", err)
	}
	defer func() { _ = env.Cleanup() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	prep, err := Default().Prepare(ctx, Spec{
		Tier: TierB,
		Argv: []string{"/bin/sh", "-c", `printf ok > "$1"`, "sh", target},
		Dir:  dir,
		Env:  env.Vars,
	})
	if err != nil {
		t.Fatalf("Prepare Tier B: %v", err)
	}
	defer prep.Cleanup()

	if prep.TempDir != "" {
		t.Fatalf("Tier B TempDir = %q, want empty", prep.TempDir)
	}
	res, err := proc.Run(ctx, proc.Options{Tier: proc.TierB, Timeout: 10 * time.Second}, prep.Cmd)
	if err != nil {
		t.Fatalf("proc.Run Tier B: %v", err)
	}
	if res.ExitCode() != 0 {
		t.Fatalf("Tier B exit code = %d, stderr=%q", res.ExitCode(), res.Stderr)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "ok" {
		t.Fatalf("Tier B output = %q, err=%v", got, err)
	}
}

func TestDarwinTierAAllowsOrdinaryReads(t *testing.T) {
	workDir := t.TempDir()
	sample := filepath.Join(workDir, "readme.txt")
	if err := os.WriteFile(sample, []byte("hello from cwd\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	resCat, _ := runTierA(t, workDir, tierAEnv(t, nil), 15*time.Second, "/bin/cat", sample)
	if resCat.ExitCode() != 0 || string(resCat.Stdout) != "hello from cwd\n" {
		t.Fatalf("cat cwd file failed: rc=%d stdout=%q stderr=%q", resCat.ExitCode(), resCat.Stdout, resCat.Stderr)
	}

	resLs, _ := runTierA(t, workDir, tierAEnv(t, nil), 15*time.Second, "/bin/ls", "/usr/bin")
	if resLs.ExitCode() != 0 || len(resLs.Stdout) == 0 {
		t.Fatalf("ls /usr/bin failed: rc=%d stderr=%q", resLs.ExitCode(), resLs.Stderr)
	}
}

func TestFinderProbeDistinguishesTimeoutFromDenial(t *testing.T) {
	for _, tc := range []struct {
		name string
		res  proc.Result
		want error
	}{
		{"deadline with no output", proc.Result{TimedOut: true}, context.DeadlineExceeded},
		{"deadline with denial-shaped output", proc.Result{TimedOut: true, Stderr: []byte("Finder got an error (-600)")}, context.DeadlineExceeded},
		{"explicit denial", proc.Result{Stages: []proc.Stage{{ExitCode: 1}}, Stderr: []byte("Finder got an error (-600)")}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := finderProbeDenial(&tc.res); err != tc.want {
				t.Errorf("probe result = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDarwinLocalReadSandboxDeniesNetwork(t *testing.T) {
	r := Default()
	if status := r.Status(); !status.Available {
		t.Skipf("seatbelt sandbox unavailable: %s", status.Reason)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, local := range []bool{false, true} {
		prep, err := r.Prepare(t.Context(), Spec{
			Tier: TierA, Argv: []string{"/usr/bin/nc", "-z", "-w", "2", "127.0.0.1", port},
			Env: tierAEnv(t, nil), Local: local,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := proc.Run(t.Context(), proc.Options{Tier: proc.TierA, Timeout: 10 * time.Second}, prep.Cmd)
		prep.Cleanup()
		if err != nil {
			t.Fatal(err)
		}
		if res.ExitCode() == 65 || res.TimedOut || (res.ExitCode() == 0) == local {
			t.Fatalf("local=%t: exit %d, timed out %t, stderr %s", local, res.ExitCode(), res.TimedOut, res.Stderr)
		}
	}
}

// A Loopback probe reaches a loopback listener; another host is refused
// with EPERM before any packet leaves (192.0.2.1 is TEST-NET-1). Seatbelt's
// "localhost" also matches this machine's own interface addresses.
func TestDarwinLoopbackSandboxAllowsOnlyThisHost(t *testing.T) {
	r := Default()
	if status := r.Status(); !status.Available {
		t.Skipf("seatbelt sandbox unavailable: %s", status.Reason)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	connect := func(host, port string) *proc.Result {
		t.Helper()
		prep, err := r.Prepare(t.Context(), Spec{
			Tier: TierA, Argv: []string{"/usr/bin/nc", "-v", "-z", "-w", "2", host, port},
			Env: tierAEnv(t, nil), Local: true, Loopback: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer prep.Cleanup()
		res, err := proc.Run(t.Context(), proc.Options{Tier: proc.TierA, Timeout: 10 * time.Second}, prep.Cmd)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := connect("127.0.0.1", port); res.ExitCode() != 0 {
		t.Fatalf("loopback connect: exit %d, stderr %s", res.ExitCode(), res.Stderr)
	}
	if res := connect("192.0.2.1", "80"); res.ExitCode() == 0 || !strings.Contains(string(res.Stderr), "Operation not permitted") {
		t.Fatalf("remote connect: exit %d, stderr %s", res.ExitCode(), res.Stderr)
	}
}
