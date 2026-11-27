//go:build unix

package proc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// waitDead polls until pid is gone or a zombie (an orphaned grandchild is
// a zombie until init reaps it, which never happens in a container without
// an init). It never signals the pid.
func waitDead(t *testing.T, pid int) {
	t.Helper()
	// Returns as soon as the kill lands; the long bound only decides when a
	// process that survived is reported.
	deadline := time.Now().Add(time.Minute)
	for time.Now().Before(deadline) {
		if exists, zombie := procState(pid); !exists || zombie {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("process %d still running", pid)
}

// assertReaped checks that our own child pid is fully gone: not running and
// not left as an unreaped zombie.
func assertReaped(t *testing.T, pid int) {
	t.Helper()
	if exists, zombie := procState(pid); exists {
		t.Fatalf("child %d not reaped (zombie=%v)", pid, zombie)
	}
}

func openFDs(t *testing.T) int {
	t.Helper()
	dir := "/dev/fd"
	if runtime.GOOS == "linux" {
		dir = "/proc/self/fd"
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	names, err := f.Readdirnames(-1) // no lstat: ReadDir fails on /dev/fd
	if err != nil {
		t.Fatal(err)
	}
	return len(names)
}

func grandchildPID(t *testing.T, out []byte) int {
	t.Helper()
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || pid <= 0 {
		t.Fatalf("no grandchild pid in %q", out)
	}
	return pid
}

func TestHardenSetsidOnly(t *testing.T) {
	c := exec.CommandContext(context.Background(), "/bin/true")
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: 1}
	Harden(TierA, c)
	a := c.SysProcAttr
	if !a.Setsid || a.Setpgid || a.Pgid != 0 || c.WaitDelay != WaitDelay || c.Cancel == nil {
		t.Fatalf("attr = %+v waitDelay=%v", a, c.WaitDelay)
	}
}

func TestSetsidNoEPERM(t *testing.T) {
	// Direct child of the test binary.
	p := Harden(TierA, helperCmd(context.Background(), t, "emit", "x", "0"))
	if err := p.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := p.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	// The helper below is itself a session leader (Setsid) and hardens its
	// own child: setsid from a session leader's child must still work.
	res, err := Run(context.Background(), Options{Tier: TierA, Timeout: testDeadline},
		helperCmd(context.Background(), t, "nested"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "nested-inner" || res.ExitCode() != 0 {
		t.Fatalf("nested: %q exit %d stderr %q", res.Stdout, res.ExitCode(), res.Stderr)
	}
	// The child really is a session leader.
	c := helperCmd(context.Background(), t, "sleep")
	p = Harden(TierA, c)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	sid, err := getsid(c.Process.Pid)
	_ = p.Kill()
	_ = p.Wait()
	if err != nil || sid != c.Process.Pid {
		t.Fatalf("getsid = %d, %v; want %d", sid, err, c.Process.Pid)
	}
}

func getsid(pid int) (int, error) {
	r, _, e := syscall.RawSyscall(syscall.SYS_GETSID, uintptr(pid), 0, 0)
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

func TestGrandchildKilledOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := helperCmd(ctx, t, "fork")
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	p := Harden(TierA, c)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	gc := grandchildPID(t, []byte(line))
	cancel()
	_ = p.Wait()
	// The grandchild sleeps for an hour: only the group kill ends it.
	waitDead(t, gc)
}

func TestGrandchildKilledOnTimeout(t *testing.T) {
	// The timeout must expire after the helper printed its grandchild's
	// pid; on a loaded machine that needs a longer timeout, so it grows.
	var res *Result
	for _, timeout := range []time.Duration{300 * time.Millisecond, 2 * time.Second, 10 * time.Second, time.Minute} {
		var err error
		res, err = Run(context.Background(), Options{Tier: TierA, Timeout: timeout},
			helperCmd(context.Background(), t, "fork"))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Stdout) > 0 {
			break
		}
	}
	if !res.TimedOut || res.Canceled || res.ExitCode() != -1 {
		t.Fatalf("res = %+v", res)
	}
	// The grandchild sleeps for an hour: only the group kill ends it.
	waitDead(t, grandchildPID(t, res.Stdout))
}

func TestGroupKilledWhenLeaderExits(t *testing.T) {
	// The grandchild holds stdout open. Killing the group as soon as the
	// leader exits (before reaping it) ends the grandchild too, so Wait
	// does not sit out WaitDelay.
	res, err := Run(context.Background(), Options{Tier: TierA, Timeout: testDeadline},
		helperCmd(context.Background(), t, "fork", "exit"))
	if err != nil {
		t.Fatal(err)
	}
	if res.TimedOut || res.ExitCode() != 0 {
		t.Fatalf("res = %+v", res)
	}
	if preReapKill {
		// Had the grandchild kept stdout open, Wait would have given up
		// after WaitDelay with ErrWaitDelay as the stage error.
		if res.Stages[0].Err != nil {
			t.Fatalf("group outlived its leader: stage %+v", res.Stages[0])
		}
	} else if !errors.Is(res.Stages[0].Err, exec.ErrWaitDelay) {
		t.Fatalf("stage = %+v", res.Stages[0])
	}
	waitDead(t, grandchildPID(t, res.Stdout))
}

func TestWaitExitDoesNotReap(t *testing.T) {
	if !preReapKill {
		t.Skip("no non-reaping exit observation on this platform")
	}
	p := Harden(TierA, helperCmd(context.Background(), t, "emit", "x", "0"))
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	pid := p.Cmd.Process.Pid
	if !p.plat.waitExit(p.Cmd.Process) {
		t.Fatal("waitExit failed")
	}
	if exists, zombie := procState(pid); !exists || !zombie {
		t.Fatalf("after waitExit: exists=%v zombie=%v, want an unreaped zombie", exists, zombie)
	}
	if err := p.Wait(); err != nil {
		t.Fatal(err)
	}
	assertReaped(t, pid)
}

func TestKillGroupErrors(t *testing.T) {
	for _, pg := range []int{-5, 0, 1} {
		if err := killGroup(pg, 0); err == nil {
			t.Errorf("killGroup(%d) accepted", pg)
		}
	}
	// A gone group is success.
	p := Harden(TierA, helperCmd(context.Background(), t, "emit", "x", "0"))
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	pid := p.Cmd.Process.Pid
	_ = p.Wait()
	if err := killGroup(pid, 0); err != nil {
		t.Errorf("gone group: %v", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root may signal any group")
	}
	// A root-owned group (signal 0 only) yields EPERM, which is surfaced.
	for _, pg := range rootGroupLeaders(t) {
		if err := killGroup(pg, 0); errors.Is(err, syscall.EPERM) {
			return
		} else if err != nil {
			t.Fatalf("killGroup(%d, 0) = %v, want EPERM or nil", pg, err)
		}
	}
	t.Skip("no root-owned process group found")
}

// rootGroupLeaders lists pids > 1 that lead their own group and run as root.
func rootGroupLeaders(t *testing.T) []int {
	var out []int
	if ents, err := os.ReadDir("/proc"); err == nil && runtime.GOOS == "linux" {
		for _, e := range ents {
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid <= 1 {
				continue
			}
			b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
			fi, serr := os.Stat("/proc/" + e.Name())
			if err != nil || serr != nil {
				continue
			}
			i := strings.LastIndexByte(string(b), ')')
			f := strings.Fields(string(b)[i+1:]) // state ppid pgrp ...
			if len(f) > 2 && f[2] == e.Name() && fi.Sys().(*syscall.Stat_t).Uid == 0 {
				out = append(out, pid)
			}
		}
		return out
	}
	b, err := exec.Command("/bin/ps", "-A", "-o", "pid=,pgid=,uid=").Output()
	if err != nil {
		t.Skipf("ps: %v", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == f[1] && f[2] == "0" && f[0] != "1" {
			pid, _ := strconv.Atoi(f[0])
			out = append(out, pid)
		}
	}
	return out
}

func TestOutputCapNoDeadlock(t *testing.T) {
	const limit = 64 << 10
	res, err := Run(context.Background(), Options{Tier: TierA, Timeout: testDeadline, StdoutCap: limit, StderrCap: limit},
		helperCmd(context.Background(), t, "spew", strconv.Itoa(10*limit)))
	if err != nil {
		t.Fatal(err)
	}
	if res.TimedOut || res.ExitCode() != 0 {
		t.Fatalf("exit %d timedOut %v", res.ExitCode(), res.TimedOut)
	}
	if len(res.Stdout) != limit || !res.StdoutTruncated || res.StdoutTotal != 10*limit {
		t.Errorf("stdout len %d trunc %v total %d", len(res.Stdout), res.StdoutTruncated, res.StdoutTotal)
	}
	if len(res.Stderr) != limit || !res.StderrTruncated || res.StderrTotal != 10*limit {
		t.Errorf("stderr len %d trunc %v total %d", len(res.Stderr), res.StderrTruncated, res.StderrTotal)
	}
}

func TestPipelineStatuses(t *testing.T) {
	ctx := context.Background()
	res, err := Run(ctx, Options{Tier: TierA, Timeout: testDeadline},
		helperCmd(ctx, t, "emit", "a\nb\nc\n", "3"),
		helperCmd(ctx, t, "upper", "0"),
		helperCmd(ctx, t, "count", "5"))
	if err != nil {
		t.Fatal(err)
	}
	var codes []int
	for _, s := range res.Stages {
		codes = append(codes, s.ExitCode)
	}
	if !slices.Equal(codes, []int{3, 0, 5}) || string(res.Stdout) != "3" || res.ExitCode() != 5 {
		t.Fatalf("codes %v stdout %q stderr %q", codes, res.Stdout, res.Stderr)
	}
}

func TestPipelineStdin(t *testing.T) {
	ctx := context.Background()
	res, err := Run(ctx, Options{Tier: TierA, Stdin: strings.NewReader("hi\n")},
		helperCmd(ctx, t, "upper", "0"), helperCmd(ctx, t, "cat"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "HI\n" {
		t.Fatalf("stdout %q", res.Stdout)
	}
}

func TestPipelineKilledAsUnit(t *testing.T) {
	var res *Result
	deadline := 400 * time.Millisecond
	for attempt := 0; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), deadline)
		// fork writes the grandchild pid into the pipe; cat stages never
		// see EOF because the grandchild holds the write end.
		var err error
		res, err = Run(ctx, Options{Tier: TierA},
			helperCmd(context.Background(), t, "fork"),
			helperCmd(context.Background(), t, "cat"),
			helperCmd(context.Background(), t, "cat"))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Stdout) == 0 && deadline < time.Minute {
			// Cancelled before fork printed its grandchild's pid: a loaded
			// machine needs a longer deadline.
			deadline *= 5
			continue
		}
		if !tsanForkCrash(res) || attempt == 3 {
			break
		}
		t.Log("race runtime crashed a forked child; retrying")
	}
	if !res.Canceled || res.TimedOut {
		t.Fatalf("res = %+v", res)
	}
	for i, s := range res.Stages {
		if s.ExitCode != -1 {
			t.Errorf("stage %d exit %d, want killed", i, s.ExitCode)
		}
	}
	// The grandchild sleeps for an hour: only the group kill ends it.
	waitDead(t, grandchildPID(t, res.Stdout))
}

func TestStartFailureCleansUp(t *testing.T) {
	ctx := context.Background()
	// Warm up so lazily created runtime descriptors (netpoller) exist
	// before counting.
	if _, err := Run(ctx, Options{Tier: TierA, Stdin: strings.NewReader("x")},
		helperCmd(ctx, t, "cat"), helperCmd(ctx, t, "cat")); err != nil {
		t.Fatal(err)
	}
	before := openFDs(t)
	missing := exec.CommandContext(ctx, filepath.Join(t.TempDir(), "missing"))
	missing.Env = minimalEnv()
	first := helperCmd(ctx, t, "sleep")
	_, err := Run(ctx, Options{Tier: TierA, Timeout: testDeadline, Stdin: strings.NewReader("x")},
		first, helperCmd(ctx, t, "cat"), missing)
	if err == nil {
		t.Fatal("want start error")
	}
	if first.Process == nil {
		t.Fatal("first stage was never started; the test needs it started")
	}
	assertReaped(t, first.Process.Pid)
	if after := openFDs(t); after != before {
		t.Fatalf("open fds %d -> %d: pipe ends leaked", before, after)
	}
}

func TestPipelinePrecheckedBeforeStart(t *testing.T) {
	ctx := context.Background()
	first := helperCmd(ctx, t, "sleep")
	doas := exec.CommandContext(ctx, "/usr/bin/doas", "id")
	doas.Env = minimalEnv()
	_, err := Run(ctx, Options{Tier: TierB}, first, doas)
	if !errors.Is(err, ErrPrivilegeDenied) || first.Process != nil {
		t.Fatalf("err = %v, first stage started: %v", err, first.Process != nil)
	}
}

func TestChildEnvScrubbed(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "s3cr3t")
	t.Setenv("CVKE_TEST_SECRET", "tok")
	t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
	t.Setenv("CVKE_TEST_PASS", "yes")
	t.Setenv("HOME", "/nonexistent/parent-home")
	for _, tier := range []Tier{TierA, TierB} {
		env, err := Env(tier, EnvOptions{
			Passthrough: []string{"CVKE_TEST_PASS", "DOCKER_HOST"},
			Scrub:       []string{"CVKE_TEST_SECRET"},
			TempRoot:    t.TempDir(),
		})
		if err != nil {
			t.Fatal(err)
		}
		c := helperCmd(context.Background(), t, "env")
		c.Env = env.Vars
		res, err := Run(context.Background(), Options{Tier: tier, Timeout: testDeadline}, c)
		_ = env.Cleanup()
		if err != nil {
			t.Fatal(err)
		}
		m := envMap(strings.Split(string(res.Stdout), "\n"))
		for _, k := range []string{"LD_PRELOAD", "AWS_SECRET_ACCESS_KEY", "CVKE_TEST_SECRET"} {
			if _, ok := m[k]; ok {
				t.Errorf("tier %s: %s leaked", tier, k)
			}
		}
		for _, k := range []string{"CVKE_TEST_PASS", "DOCKER_HOST"} {
			if _, ok := m[k]; ok != (tier == TierB) {
				t.Errorf("tier %s: %s present=%v", tier, k, ok)
			}
		}
		if m["HOME"] == "/nonexistent/parent-home" {
			t.Errorf("tier %s: HOME taken from the parent environment", tier)
		}
		if m["TMPDIR"] != env.TempDir || m["PATH"] != trustedPathEnv() {
			t.Errorf("tier %s: TMPDIR %q PATH %q", tier, m["TMPDIR"], m["PATH"])
		}
	}
}

func TestCallerTempDirChecks(t *testing.T) {
	base := t.TempDir()
	private := filepath.Join(base, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	env, err := Env(TierA, EnvOptions{TempDir: private})
	if err != nil {
		t.Fatal(err)
	}
	_ = env.Cleanup()
	if _, err := os.Stat(private); err != nil {
		t.Fatalf("caller-owned TempDir removed: %v", err)
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{open, link, file, filepath.Join(base, "missing")} {
		if _, err := Env(TierA, EnvOptions{TempDir: bad}); err == nil {
			t.Errorf("TempDir %s accepted", bad)
		}
	}
}

func TestTempRootChecks(t *testing.T) {
	base := t.TempDir()
	shared := filepath.Join(base, "shared")
	sticky := filepath.Join(base, "sticky")
	for _, d := range []string{shared, sticky} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, err := Env(TierA, EnvOptions{TempRoot: shared}); err == nil {
		t.Error("world-writable non-sticky TempRoot accepted")
	}
	env, err := Env(TierA, EnvOptions{TempRoot: sticky})
	if err != nil {
		t.Fatalf("sticky TempRoot: %v", err)
	}
	if fi, err := os.Lstat(env.TempDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("created TempDir %v %v", fi, err)
	}
	_ = env.Cleanup()
}

func TestCleanupDoesNotFollowSymlinks(t *testing.T) {
	victim := t.TempDir()
	keep := filepath.Join(victim, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()

	// A child plants a symlink inside its TMPDIR.
	env, err := Env(TierA, EnvOptions{TempRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(env.TempDir, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := env.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("cleanup followed a symlink inside TMPDIR: %v", err)
	}

	// The TMPDIR itself is replaced by a symlink.
	env, err = Env(TierA, EnvOptions{TempRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(env.TempDir, env.TempDir+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, env.TempDir); err != nil {
		t.Fatal(err)
	}
	if err := env.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("cleanup followed a swapped-in TMPDIR symlink: %v", err)
	}
}

func TestTrustedPathAndLookPath(t *testing.T) {
	tp := TrustedPath()
	if tp[0] != "/usr/bin" && tp[0] != "/usr/sbin" {
		t.Errorf("system dirs must come first: %v", tp)
	}
	if runtime.GOOS == "darwin" {
		if i := slices.Index(tp, "/opt/homebrew/bin"); i < slices.Index(tp, "/bin") {
			t.Errorf("homebrew must follow system dirs: %v", tp)
		}
	}
	// A planted executable in cwd or a relative PATH entry is never used.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cvke-planted"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PATH", ".:"+dir)
	if _, err := LookPath("cvke-planted"); !errors.Is(err, ErrNotFound) {
		t.Errorf("planted: err = %v", err)
	}
	got, err := LookPath("ls")
	if err != nil || !filepath.IsAbs(got) || !slices.Contains(tp, filepath.Dir(got)) {
		t.Errorf("ls -> %q, %v", got, err)
	}
	for _, bad := range []string{"./cvke-planted", "bin/ls", "/usr/bin/../bin/ls"} {
		if _, err := LookPath(bad); err == nil {
			t.Errorf("LookPath(%q) accepted", bad)
		}
	}
	if got, err := LookPath(filepath.Join(dir, "cvke-planted")); err != nil || got != filepath.Join(dir, "cvke-planted") {
		t.Errorf("absolute path: %q, %v", got, err)
	}
	if _, err := LookPath(filepath.Join(dir, "missing")); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing absolute: %v", err)
	}
}

func TestResolveTrust(t *testing.T) {
	ls, err := Resolve("ls")
	if err != nil {
		t.Fatal(err)
	}
	if !ls.SystemOwned || !filepath.IsAbs(ls.RealPath) {
		t.Errorf("Resolve(ls) = %+v, want SystemOwned", ls)
	}
	// An executable in a user (or /tmp-rooted) directory is found when
	// named absolutely, but is not system-owned.
	dir := t.TempDir()
	planted := filepath.Join(dir, "tool")
	if err := os.WriteFile(planted, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if r, err := Resolve(planted); err != nil || r.SystemOwned || r.Path != planted {
		t.Errorf("Resolve(planted) = %+v, %v", r, err)
	}
	// A symlink to a system binary: Path is the link, RealPath the target,
	// and the verdict is about the target.
	link := filepath.Join(dir, "ls-link")
	if err := os.Symlink(ls.RealPath, link); err != nil {
		t.Fatal(err)
	}
	r, err := Resolve(link)
	if err != nil || r.Path != link || r.RealPath != ls.RealPath || !r.SystemOwned {
		t.Errorf("Resolve(link) = %+v, %v", r, err)
	}
	// A symlink from a system location to a user file is not system-owned.
	evil := filepath.Join(dir, "evil-link")
	if err := os.Symlink(planted, evil); err != nil {
		t.Fatal(err)
	}
	if r, err := Resolve(evil); err != nil || r.SystemOwned {
		t.Errorf("Resolve(evil) = %+v, %v", r, err)
	}
	// A group/other-writable file is never system-owned, even if found.
	if err := os.Chmod(planted, 0o777); err != nil {
		t.Fatal(err)
	}
	if r, _ := Resolve(planted); r.SystemOwned {
		t.Error("writable file judged system-owned")
	}
	// Homebrew prefixes are on the PATH but are user-owned.
	if runtime.GOOS == "darwin" {
		ents, _ := os.ReadDir("/opt/homebrew/bin")
		for _, e := range ents {
			r, err := Resolve(filepath.Join("/opt/homebrew/bin", e.Name()))
			if err == nil {
				if r.SystemOwned {
					t.Errorf("homebrew %s judged system-owned: %+v", e.Name(), r)
				}
				break
			}
		}
	}
}

// fakeSudo writes a stand-in sudo that only accepts exactly
// "-n WANT" and otherwise reports its argv, and pins it.
func fakeSudo(t *testing.T, want string) string {
	t.Helper()
	fake := filepath.Join(t.TempDir(), "sudo")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$#" -ne 2 ] || [ "$1" != "-n" ] || [ "$2" != %q ]; then
  echo "fake sudo: unexpected argv: $*" >&2
  exit 99
fi
echo 'sudo: a password is required' >&2
exit 1
`, want)
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	pinSudo(t, fake)
	return fake
}

func pinSudo(t *testing.T, path string) {
	t.Helper()
	old := pinnedSudo
	pinnedSudo = func() (string, error) { return path, nil }
	t.Cleanup(func() { pinnedSudo = old })
}

func TestSudoArgv(t *testing.T) {
	const pin = "/usr/bin/sudo"
	pinSudo(t, pin)
	ls, err := LookPath("ls")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		tier Tier
		in   []string
		want []string // nil: denied
	}{
		{"not a launcher", TierA, []string{"/bin/ls", "-S"}, []string{"/bin/ls", "-S"}},
		{"bare sudo, bare command", TierB, []string{"sudo", "ls", "-l"}, []string{pin, "-n", ls, "-l"}},
		{"already -n", TierB, []string{pin, "-n", "/bin/ls"}, []string{pin, "-n", "/bin/ls"}},
		{"-nu cluster", TierB, []string{pin, "-nu", "root", "/bin/ls"}, []string{pin, "-nu", "root", "/bin/ls"}},
		{"user and group", TierB, []string{"sudo", "-u", "www-data", "-g", "#33", "--", "/bin/ls", "-S"},
			[]string{pin, "-n", "-u", "www-data", "-g", "#33", "--", "/bin/ls", "-S"}},
		{"long forms", TierB, []string{pin, "--non-interactive", "--user=root", "--group", "wheel", "/bin/ls"},
			[]string{pin, "--non-interactive", "--user=root", "--group", "wheel", "/bin/ls"}},
		{"command flags untouched", TierB, []string{"sudo", "--", "/bin/ls", "-S", "-E"}, []string{pin, "-n", "--", "/bin/ls", "-S", "-E"}},

		{"tier A", TierA, []string{pin, "-n", "/bin/ls"}, nil},
		{"other sudo path", TierB, []string{"/tmp/x/sudo", "-n", "/bin/ls"}, nil},
		{"upper-case sudo", TierB, []string{"/usr/bin/SUDO", "-n", "/bin/ls"}, nil},
		{"no command (implied shell)", TierB, []string{"sudo"}, nil},
		{"only options", TierB, []string{"sudo", "-n", "-u", "root"}, nil},
		{"only --", TierB, []string{"sudo", "-n", "--"}, nil},
		{"env assignment", TierB, []string{"sudo", "-n", "FOO=bar", "/bin/ls"}, nil},
		{"env assignment after --", TierB, []string{"sudo", "-n", "--", "LD_PRELOAD=/x", "/bin/ls"}, nil},
		{"user value looks like flags", TierB, []string{"sudo", "-u", "-Sx", "/bin/ls"}, nil},
		{"attached user value", TierB, []string{"sudo", "-uroot", "/bin/ls"}, nil},
		{"u not last in cluster", TierB, []string{"sudo", "-un", "root", "/bin/ls"}, nil},
		{"nested sudo", TierB, []string{"sudo", "-n", "/usr/bin/sudo", "/bin/ls"}, nil},
		{"nested doas", TierB, []string{"sudo", "-n", "/usr/local/bin/doas", "/bin/ls"}, nil},
		{"nested via env", TierB, []string{"sudo", "-n", "/usr/bin/env", "sudo", "ls"}, nil},
		{"nested bare su", TierB, []string{"sudo", "-n", "su"}, nil},
		{"relative command", TierB, []string{"sudo", "-n", "./ls"}, nil},
		{"unclean command", TierB, []string{"sudo", "-n", "/usr/bin/../bin/ls"}, nil},
		{"unknown bare command", TierB, []string{"sudo", "-n", "cvke-no-such-tool"}, nil},
		{"bare -", TierB, []string{"sudo", "-", "/bin/ls"}, nil},
		{"doas", TierB, []string{"doas", "/bin/ls"}, nil},
		{"su", TierB, []string{"/bin/su", "-"}, nil},
		{"pkexec", TierB, []string{"pkexec", "/bin/ls"}, nil},
		{"run0", TierB, []string{"run0", "/bin/ls"}, nil},
		{"sudoedit", TierB, []string{"/usr/bin/sudoedit", "/etc/hosts"}, nil},
	}
	for _, opt := range []string{"-S", "-A", "-E", "-s", "-i", "-e", "-l", "-v", "-k", "-K", "-b", "-h", "-H", "-P",
		"-nA", "-nS", "-ns", "--preserve-env", "--preserve-env=PATH", "--login", "--shell", "--stdin", "--askpass",
		"--edit", "--list", "--validate", "--background", "--bogus", "--non-interactive=yes"} {
		tests = append(tests, struct {
			name string
			tier Tier
			in   []string
			want []string
		}{"option " + opt, TierB, []string{"sudo", opt, "/bin/ls"}, nil})
	}
	for _, opt := range [][]string{{"-C", "3"}, {"-p", "pw:"}, {"-T", "5"}, {"-D", "/"}, {"-R", "/"}, {"-r", "x"}, {"-t", "x"}, {"-U", "x"}} {
		tests = append(tests, struct {
			name string
			tier Tier
			in   []string
			want []string
		}{"option " + opt[0], TierB, append([]string{"sudo", opt[0], opt[1]}, "/bin/ls"), nil})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SudoArgv(tt.tier, tt.in)
			if tt.want == nil {
				if !errors.Is(err, ErrPrivilegeDenied) {
					t.Fatalf("got %q, %v; want ErrPrivilegeDenied", got, err)
				}
				return
			}
			if err != nil || !slices.Equal(got, tt.want) {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
	// Launchers other than sudo are refused with ErrPrivilegeDenied, not as
	// a sudo grammar violation.
	if _, err := SudoArgv(TierB, []string{"doas", "/bin/ls"}); errors.Is(err, ErrSudoDenied) {
		t.Errorf("doas reported as a sudo grammar error: %v", err)
	}
}

func TestLaunchRefusesPrivilegeLaunchers(t *testing.T) {
	ctx := context.Background()
	fake := fakeSudo(t, "/bin/ls")
	link := filepath.Join(t.TempDir(), "innocent")
	if err := os.Symlink(fake, link); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "doas")
	if err := os.WriteFile(other, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		tier Tier
		argv []string
	}{
		{"raw -E", TierB, []string{fake, "-E", "/bin/ls"}},
		{"missing -n", TierB, []string{fake, "/bin/ls"}},
		{"implied shell", TierB, []string{fake, "-n"}},
		{"tier A", TierA, []string{fake, "-n", "/bin/ls"}},
		{"symlink to sudo", TierB, []string{link, "-n", "/bin/ls"}},
		{"doas", TierB, []string{other, "/bin/ls"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := exec.CommandContext(ctx, tc.argv[0], tc.argv[1:]...)
			c.Env = minimalEnv()
			if _, err := Run(ctx, Options{Tier: tc.tier}, c); !errors.Is(err, ErrPrivilegeDenied) {
				t.Fatalf("Run: err = %v", err)
			}
			if c.Process != nil {
				t.Fatal("launcher was started")
			}
			c = exec.CommandContext(ctx, tc.argv[0], tc.argv[1:]...)
			c.Env = minimalEnv()
			if err := Harden(tc.tier, c).Start(); !errors.Is(err, ErrPrivilegeDenied) || c.Process != nil {
				t.Fatalf("Start: err = %v", err)
			}
		})
	}
}

func TestSudoPasswordIsCleanError(t *testing.T) {
	// A fake pinned sudo that behaves like sudo -n without NOPASSWD, but
	// only for exactly the argv SudoArgv must produce.
	ls, err := LookPath("ls")
	if err != nil {
		t.Fatal(err)
	}
	fakeSudo(t, ls)
	argv, err := SudoArgv(TierB, []string{"sudo", "ls"})
	if err != nil {
		t.Fatal(err)
	}
	c := exec.CommandContext(context.Background(), argv[0], argv[1:]...)
	c.Env = minimalEnv()
	res, err := Run(context.Background(), Options{Tier: TierB, Timeout: time.Minute}, c)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(res.Stages[0].Err, ErrSudoPassword) || res.ExitCode() != 1 {
		t.Fatalf("stage = %+v stderr %q", res.Stages[0], res.Stderr)
	}
}
