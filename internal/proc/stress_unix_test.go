//go:build unix

package proc

import (
	"context"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

// tsanForkCrash reports a stage that died of SIGSEGV under the race
// detector on macOS. Go's race runtime can crash a freshly forked child
// before it execs (ThreadSanitizer's TraceSwitchPart inside
// syscall.forkAndExecInChild; the crash report names the test binary, not
// the target), most often under CPU load. That is a toolchain fault, not a
// proc one, so tests retry such a run.
func tsanForkCrash(res *Result) bool {
	if !raceEnabled || runtime.GOOS != "darwin" || res == nil {
		return false
	}
	for _, st := range res.Stages {
		if st.Signal == "segmentation fault" {
			return true
		}
	}
	return false
}

// TestPipelineStressNoSpuriousCleanupErrors runs a short multi-stage
// pipeline of system tools many times. Once a stage's leader has exited,
// a group member that is still exiting must not turn the completed stage
// into an error (XNU's killpg reports EPERM for such a group).
func TestPipelineStressNoSpuriousCleanupErrors(t *testing.T) {
	iterations := 200
	if testing.Short() || raceEnabled && runtime.GOOS == "darwin" {
		// The darwin race runtime occasionally crashes or hangs a forked
		// child before it execs (see tsanForkCrash); keep the exposure
		// small there. The full count runs in every non-race build.
		iterations = 25
	}
	var bins []string
	for _, name := range []string{"printf", "cat", "head", "wc"} {
		r, err := Resolve(name)
		if err != nil {
			t.Skipf("%s unavailable: %v", name, err)
		}
		bins = append(bins, r.RealPath)
	}
	ctx := context.Background()
	retries := 0
	for i := 0; i < iterations; i++ {
		cmds := []*exec.Cmd{
			exec.CommandContext(ctx, bins[0], "a\nb\nc\nd\n"),
			exec.CommandContext(ctx, bins[1]),
			exec.CommandContext(ctx, bins[2], "-n", "2"),
			exec.CommandContext(ctx, bins[3], "-l"),
		}
		for _, c := range cmds {
			c.Env = minimalEnv()
		}
		res, err := Run(ctx, Options{Tier: TierA, Timeout: time.Minute}, cmds...)
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		if tsanForkCrash(res) && retries < 10 {
			retries++
			t.Logf("iteration %d: race runtime crashed a forked child; retrying", i)
			i--
			continue
		}
		for j, st := range res.Stages {
			if st.Err != nil || st.Cleanup != nil {
				t.Fatalf("iteration %d stage %d: %+v (stdout %q)", i, j, st, res.Stdout)
			}
		}
		if res.ExitCode() != 0 {
			t.Fatalf("iteration %d: exit %d stderr %q", i, res.ExitCode(), res.Stderr)
		}
	}
}

// TestRunRedirects covers the two admitted per-stage redirections and
// their POSIX left-to-right order, including inside a pipeline.
func TestRunRedirects(t *testing.T) {
	sh, err := Resolve("sh")
	if err != nil {
		t.Skip(err)
	}
	cat, err := Resolve("cat")
	if err != nil {
		t.Skip(err)
	}
	ctx := context.Background()
	both := func() *exec.Cmd {
		c := exec.CommandContext(ctx, sh.RealPath, "-c", "printf out; printf err >&2")
		c.Env = minimalEnv()
		return c
	}
	catCmd := func() *exec.Cmd {
		c := exec.CommandContext(ctx, cat.RealPath)
		c.Env = minimalEnv()
		return c
	}
	for _, tc := range []struct {
		name           string
		redirects      [][]Redirect
		pipe           bool
		stdout, stderr string
	}{
		{"none", nil, false, "out", "err"},
		{"2>&1", [][]Redirect{{StderrToStdout}}, false, "outerr", ""},
		{">/dev/null", [][]Redirect{{StdoutToNull}}, false, "", "err"},
		{">/dev/null 2>&1", [][]Redirect{{StdoutToNull, StderrToStdout}}, false, "", ""},
		{"2>&1 >/dev/null", [][]Redirect{{StderrToStdout, StdoutToNull}}, false, "err", ""},
		{"2>&1 | cat", [][]Redirect{{StderrToStdout}}, true, "outerr", ""},
		{"2>&1 >/dev/null | cat", [][]Redirect{{StderrToStdout, StdoutToNull}}, true, "err", ""},
		{"| cat >/dev/null", [][]Redirect{nil, {StdoutToNull}}, true, "", "err"},
	} {
		cmds := []*exec.Cmd{both()}
		if tc.pipe {
			cmds = append(cmds, catCmd())
		}
		res, err := Run(ctx, Options{Tier: TierA, Timeout: time.Minute, Redirects: tc.redirects}, cmds...)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if string(res.Stdout) != tc.stdout || string(res.Stderr) != tc.stderr || res.ExitCode() != 0 {
			t.Errorf("%s: stdout %q stderr %q exit %d", tc.name, res.Stdout, res.Stderr, res.ExitCode())
		}
		if res.StdoutTotal != int64(len(tc.stdout)) || res.StderrTotal != int64(len(tc.stderr)) {
			t.Errorf("%s: totals %d %d", tc.name, res.StdoutTotal, res.StderrTotal)
		}
	}
	if _, err := Run(ctx, Options{Tier: TierA, Redirects: [][]Redirect{{99}}}, both()); err == nil {
		t.Error("unknown redirect accepted")
	}
	if _, err := Run(ctx, Options{Tier: TierA, Redirects: [][]Redirect{nil, nil}}, both()); err == nil {
		t.Error("extra redirect list accepted")
	}
}
