//go:build unix

package proc

import (
	"bufio"
	"context"
	"errors"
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

// waitGone polls until pid no longer exists (zombies are reaped by init
// after their parent dies, so this can take a moment).
func waitGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("grandchild %d still alive", pid)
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
	Harden(c)
	a := c.SysProcAttr
	if !a.Setsid || a.Setpgid || a.Pgid != 0 || c.WaitDelay != WaitDelay || c.Cancel == nil {
		t.Fatalf("attr = %+v waitDelay=%v", a, c.WaitDelay)
	}
}

func TestSetsidNoEPERM(t *testing.T) {
	// Direct child of the test binary.
	p := Harden(helperCmd(context.Background(), t, "emit", "x", "0"))
	if err := p.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := p.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	// The helper below is itself a session leader (Setsid) and hardens its
	// own child: setsid from a session leader's child must still work.
	res, err := Run(context.Background(), Options{Timeout: 10 * time.Second},
		helperCmd(context.Background(), t, "nested"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "nested-inner" || res.ExitCode() != 0 {
		t.Fatalf("nested: %q exit %d stderr %q", res.Stdout, res.ExitCode(), res.Stderr)
	}
	// The child really is a session leader.
	c := helperCmd(context.Background(), t, "sleep")
	p = Harden(c)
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
	p := Harden(c)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	gc := grandchildPID(t, []byte(line))
	cancel()
	start := time.Now()
	_ = p.Wait()
	if d := time.Since(start); d > WaitDelay+time.Second {
		t.Errorf("Wait took %v", d)
	}
	waitGone(t, gc)
}

func TestGrandchildKilledOnTimeout(t *testing.T) {
	start := time.Now()
	res, err := Run(context.Background(), Options{Timeout: 300 * time.Millisecond},
		helperCmd(context.Background(), t, "fork"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut || res.Canceled || res.ExitCode() != -1 {
		t.Fatalf("res = %+v", res)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Run took %v", d)
	}
	waitGone(t, grandchildPID(t, res.Stdout))
}

func TestGrandchildReapedAfterNormalExit(t *testing.T) {
	res, err := Run(context.Background(), Options{Timeout: 10 * time.Second},
		helperCmd(context.Background(), t, "fork", "exit"))
	if err != nil {
		t.Fatal(err)
	}
	// The grandchild holds stdout, so the I/O wait ends after WaitDelay.
	if res.TimedOut || res.ExitCode() != 0 || !errors.Is(res.Stages[0].Err, exec.ErrWaitDelay) {
		t.Fatalf("res = %+v", res)
	}
	waitGone(t, grandchildPID(t, res.Stdout))
}

func TestOutputCapNoDeadlock(t *testing.T) {
	const limit = 64 << 10
	res, err := Run(context.Background(), Options{Timeout: 20 * time.Second, StdoutCap: limit, StderrCap: limit},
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
	res, err := Run(ctx, Options{Timeout: 10 * time.Second},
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
	res, err := Run(ctx, Options{Stdin: strings.NewReader("hi\n")},
		helperCmd(ctx, t, "upper", "0"), helperCmd(ctx, t, "cat"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "HI\n" {
		t.Fatalf("stdout %q", res.Stdout)
	}
}

func TestPipelineKilledAsUnit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	// fork writes the grandchild pid into the pipe; cat stages never see EOF
	// because the grandchild holds the write end.
	res, err := Run(ctx, Options{},
		helperCmd(context.Background(), t, "fork"),
		helperCmd(context.Background(), t, "cat"),
		helperCmd(context.Background(), t, "cat"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Canceled || res.TimedOut {
		t.Fatalf("res = %+v", res)
	}
	for i, s := range res.Stages {
		if s.ExitCode != -1 {
			t.Errorf("stage %d exit %d, want killed", i, s.ExitCode)
		}
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Run took %v", d)
	}
	waitGone(t, grandchildPID(t, res.Stdout))
}

func TestStartFailureCleansUp(t *testing.T) {
	ctx := context.Background()
	_, err := Run(ctx, Options{Timeout: 5 * time.Second},
		helperCmd(ctx, t, "sleep"),
		exec.CommandContext(ctx, filepath.Join(t.TempDir(), "missing")))
	if err == nil {
		t.Fatal("want start error")
	}
}

func TestChildEnvScrubbed(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "s3cr3t")
	t.Setenv("CVKE_TEST_SECRET", "tok")
	t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
	t.Setenv("CVKE_TEST_PASS", "yes")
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
		res, err := Run(context.Background(), Options{Timeout: 10 * time.Second}, c)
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
		if m["TMPDIR"] != env.TempDir || m["PATH"] != trustedPathEnv() {
			t.Errorf("tier %s: TMPDIR %q PATH %q", tier, m["TMPDIR"], m["PATH"])
		}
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

func TestSudoPasswordIsCleanError(t *testing.T) {
	// A fake "sudo" that behaves like sudo -n without NOPASSWD.
	dir := t.TempDir()
	fake := filepath.Join(dir, "sudo")
	script := "#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	argv, err := SudoArgv(TierB, []string{fake, "systemctl", "restart", "nginx"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Options{Timeout: 5 * time.Second},
		exec.CommandContext(context.Background(), argv[0], argv[1:]...))
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(res.Stages[0].Err, ErrSudoPassword) || res.ExitCode() != 1 {
		t.Fatalf("stage = %+v", res.Stages[0])
	}
}
