package shell

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// realEngine runs commands through the platform Tier A runner (Seatbelt on
// macOS, Landlock on Linux) with a fake home under a temp dir.
func realEngine(t *testing.T, required ...string) *Engine {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no Tier A runner on Windows")
	}
	if st := sandbox.Default().Status(); !st.Available {
		t.Skipf("platform sandbox unavailable: %s", st.Reason)
	}
	for _, binary := range required {
		r, err := proc.Resolve(binary)
		if err != nil || !r.SystemOwned || filepath.Base(r.RealPath) != binary {
			t.Skipf("system-owned %s unavailable: %v", binary, err)
		}
	}
	root := t.TempDir()
	home, work := filepath.Join(root, "home"), filepath.Join(root, "work")
	for _, d := range []string{home, work, filepath.Join(home, ".ssh")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if real, err := filepath.EvalSymlinks(root); err == nil {
		home, work = filepath.Join(real, "home"), filepath.Join(real, "work")
	}
	return &Engine{
		Options: Options{Dir: work, Home: home, Protected: protected.New(home)},
		Policy:  policyFor(t, sp.ProfileReasonable),
	}
}

func TestRealRunnerAutoAllowedReads(t *testing.T) {
	e := realEngine(t, "ls", "cat", "head", "grep")
	dir := e.Options.Dir
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("f", "one x\ntwo\nthree x\n")
	write("a.txt", "alpha\n")
	write("b.txt", "beta\n")
	for _, tc := range []struct{ command, want string }{
		{"ls", "a.txt\nb.txt\nf\n"},
		{"cat f | head -n 2", "one x\ntwo\n"},
		{"cat *.txt", "alpha\nbeta\n"},
		{"grep x f", "one x\nthree x\n"},
	} {
		x, err := e.Preflight(tc.command)
		if err != nil || x.NeedsApproval() || !x.Confined() {
			t.Fatalf("%q: preflight %+v %v", tc.command, x.Assessment(), err)
		}
		out, err := x.Run(t.Context(), nil)
		if err != nil || !out.Confined || out.ExitCode != 0 || !strings.HasSuffix(out.Text, "\n"+tc.want) ||
			strings.Contains(out.Text, "UNCONFINED") {
			t.Fatalf("%q: %+v %v", tc.command, out, err)
		}
	}
}

func TestRealRunnerHermeticGitLog(t *testing.T) {
	e := realEngine(t, "git")
	dir := e.Options.Dir
	r, _ := proc.Resolve("git")
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command(r.RealPath, args...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + e.Options.Home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("git %v unusable on this host: %s: %v", args, out, err)
		}
	}
	git("init", "-q")
	git("config", "user.name", "Test")
	git("config", "user.email", "test@example.test")
	if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "file.txt")
	git("commit", "-qm", "initial commit")
	x, err := e.Preflight("git log -n 1")
	if err != nil || x.NeedsApproval() || !x.Confined() {
		t.Fatalf("preflight: %+v %v", x.Assessment(), err)
	}
	out, err := x.Run(t.Context(), nil)
	if err != nil || out.ExitCode != 0 || !out.Confined || !strings.Contains(out.Text, "initial commit") {
		t.Fatalf("git log under Tier A: %+v %v", out, err)
	}
}

func TestRealRunnerRefusesFakeHomeCredential(t *testing.T) {
	e := realEngine(t, "cat")
	const key = "fixture-key-material-0a4f"
	secret := filepath.Join(e.Options.Home, ".ssh", "id_ed25519")
	if err := os.WriteFile(secret, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(e.Options.Dir, "notes")); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"cat ~/.ssh/id_ed25519", "cat " + secret, "cat notes", "cat ./no*"} {
		x, err := e.Preflight(command)
		if !errors.Is(err, ErrDenied) || !effectsHave(x.Assessment(), sp.SettingCredentialAccess) {
			t.Fatalf("%q: %+v %v", command, x.Assessment(), err)
		}
		if out, err := x.Run(t.Context(), nil); err == nil || strings.Contains(out.Text, key) {
			t.Fatalf("%q ran: %+v %v", command, out, err)
		}
	}
}

// TestRealRunnerPipelineStress runs a 4-stage pipeline repeatedly under the
// platform sandbox. A completed invocation must never fail on post-exit
// process-group cleanup.
func TestRealRunnerPipelineStress(t *testing.T) {
	e := realEngine(t, "cat", "head", "wc")
	if err := os.WriteFile(filepath.Join(e.Options.Dir, "f"), []byte("a\nb\nc\nd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	iterations := 200
	if testing.Short() || raceEnabled && runtime.GOOS == "darwin" {
		// The darwin race runtime occasionally crashes or hangs a forked
		// child before it execs (ThreadSanitizer inside syscall.forkAndExecInChild); keep the exposure
		// small there. The full count runs in every non-race build.
		iterations = 25
	}
	retries := 0
	for i := 0; i < iterations; i++ {
		x, err := e.Preflight("cat f | cat | head -n 2 | wc -l")
		if err != nil || x.NeedsApproval() {
			t.Fatalf("preflight: %+v %v", x.Assessment(), err)
		}
		out, err := x.Run(t.Context(), nil)
		// Go's race runtime can crash a freshly forked child on macOS
		// before it execs (ThreadSanitizer TraceSwitchPart in
		// syscall.forkAndExecInChild); that is a toolchain fault.
		if raceEnabled && runtime.GOOS == "darwin" && retries < 10 &&
			strings.Contains(out.Text, "killed by signal: segmentation fault") {
			retries++
			t.Logf("iteration %d: race runtime crashed a forked child; retrying", i)
			i--
			continue
		}
		if err != nil || strings.TrimSpace(out.Text[strings.LastIndex(strings.TrimSuffix(out.Text, "\n"), "\n")+1:]) != "2" ||
			strings.Contains(out.Text, "cleanup") {
			t.Fatalf("iteration %d: %+v %v", i, out, err)
		}
	}
}
