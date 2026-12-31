// Tests the auto profile's execution modes, access, environment, delete check, facts and taint.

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
	"testing"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func setProjectSupport(t *testing.T, on bool) {
	t.Helper()
	saved := projectSupported
	projectSupported = on
	t.Cleanup(func() { projectSupported = saved })
}

func autoEngine(t *testing.T) (*Engine, *recordingSandbox) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("proc.Resolve cannot attest Windows executable ownership")
	}
	setProjectSupport(t, true)
	root := realTempDir(t)
	home, work, cache := filepath.Join(root, "home"), filepath.Join(root, "home", "work"), filepath.Join(root, "cache")
	temp := filepath.Join(root, "tmp")
	t.Setenv("TMPDIR", temp)
	for _, dir := range []string{work, cache, temp} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sb := &recordingSandbox{available: true}
	return &Engine{
		Options: Options{Dir: work, Home: home, Protected: protected.New(home)},
		Policy:  policyFor(t, sp.ProfileAuto), Sandbox: sb, CacheDir: cache,
	}, sb
}

func usePrivateTempRoot(t *testing.T, e *Engine) {
	t.Helper()
	root := filepath.Dir(e.Options.Home)
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", root)
}

func writeProjectFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func testGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	r, err := proc.Resolve("git")
	if err != nil || !r.SystemOwned {
		t.Skipf("system-owned git unavailable: %v", err)
	}
	cmd := exec.Command(r.RealPath, append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.test"}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_ALLOW_PROTOCOL=file"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %s: %v", args, out, err)
	}
}

func testRepository(t *testing.T, dir string) {
	t.Helper()
	testGit(t, dir, "init", "-q", "-b", "main")
	writeProjectFile(t, filepath.Join(dir, ".gitignore"), "build/\n*.o\n")
	writeProjectFile(t, filepath.Join(dir, "src", "main.go"), "package main\n")
	writeProjectFile(t, filepath.Join(dir, "clean.txt"), "clean\n")
	testGit(t, dir, "add", "-A")
	testGit(t, dir, "commit", "-qm", "start")
}

func TestProjectModes(t *testing.T) {
	const touch, build, install, remote = "touch a", "go build ./...", "npm install", "git push origin main"
	for _, tc := range []struct {
		name, command string
		access        Access
		unsupported   bool
		unavailable   bool
		route         Route
		mode          executionMode
		silent        bool
	}{
		{name: "read", command: "ls", route: RouteRead, mode: confined, silent: true},
		{name: "read with access", command: "ls", access: AccessFull, route: RouteRead, mode: confined, silent: true},
		{name: "several reads", command: "ls && pwd", route: RouteRead, mode: approvedShell, silent: true},
		{name: "change", command: touch, route: RouteSandbox, mode: projectSandbox, silent: true},
		{name: "build", command: build, route: RouteSandbox, mode: projectSandbox, silent: true},
		{name: "build with network", command: build, access: AccessNetwork, route: RouteReview, mode: projectNetwork},
		{name: "build with full access", command: build, access: AccessFull, route: RouteReview, mode: approvedShell},
		{name: "install", command: install, route: RouteReview, mode: projectNetwork},
		{name: "install with network", command: install, access: AccessNetwork, route: RouteReview, mode: projectNetwork},
		{name: "install with full access", command: install, access: AccessFull, route: RouteReview, mode: approvedShell},
		{name: "download", command: "curl https://example.com", route: RouteReview, mode: projectNetwork},
		{name: "push", command: remote, route: RouteReview, mode: approvedShell},
		{name: "push with network", command: remote, access: AccessNetwork, route: RouteReview, mode: approvedShell},
		{name: "outside", command: "touch ../other", route: RouteReview, mode: approvedShell},
		{name: "person", command: "crontab -r", route: RoutePerson, mode: approvedShell},
		{name: "person with network", command: "crontab -r", access: AccessNetwork, route: RoutePerson, mode: approvedShell},
		{name: "unsupported", command: build, unsupported: true, route: RouteReview, mode: approvedShell},
		{name: "unsupported with network", command: build, access: AccessNetwork, unsupported: true, route: RouteReview, mode: approvedShell},
		{name: "unsupported install", command: install, unsupported: true, route: RouteReview, mode: approvedShell},
		{name: "unavailable", command: build, unavailable: true, route: RouteReview, mode: approvedShell},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, sb := autoEngine(t)
			setProjectSupport(t, !tc.unsupported)
			sb.available = !tc.unavailable
			x, err := e.PreflightAccess(tc.command, tc.access)
			if err != nil {
				t.Fatal(err)
			}
			route, reason := x.Route()
			if route != tc.route || x.mode != tc.mode || x.NeedsApproval() == tc.silent || reason == "" {
				t.Errorf("route %s (%s), mode %q, needs approval %t; want %s, %q, %t", route, reason, x.mode, x.NeedsApproval(), tc.route, tc.mode, !tc.silent)
			}
			if tc.route == RouteReview && tc.command == build && (tc.unsupported || tc.unavailable) && reason != "no project sandbox on this system" {
				t.Errorf("reason %q", reason)
			}
			x.RequireApproval()
			if !x.NeedsApproval() {
				t.Error("a required approval was dropped")
			}
		})
	}
}

func TestProjectModesRefuse(t *testing.T) {
	e, _ := autoEngine(t)
	for _, command := range []string{"rm -rf ~", "rm -rf \"$PWD\"", "mkfs.ext4 disk.img", "cat ~/.cvkeharness/config.yaml", "cd ~; rm -rf *"} {
		for _, access := range []Access{AccessDefault, AccessNetwork, AccessFull} {
			x, err := e.PreflightAccess(command, access)
			if route, reason := x.Route(); !errors.Is(err, ErrDenied) || route != RouteBlocked || reason == "" {
				t.Errorf("%q with %q: %v, route %s (%s)", command, access, err, route, reason)
			}
			if _, err := x.Run(t.Context(), approveOnce(x.Digest())); !errors.Is(err, ErrDenied) {
				t.Errorf("%q ran: %v", command, err)
			}
		}
	}
	if err := os.Symlink(e.Options.Home, filepath.Join(e.Options.Dir, "up")); err != nil {
		t.Fatal(err)
	}
	if x, err := e.Preflight("rm -rf up/"); err == nil && !x.NeedsApproval() {
		t.Error("a delete through a link to home runs silently")
	}
	if _, err := e.PreflightAccess("ls", "root"); err == nil {
		t.Error("an unknown access value was accepted")
	}
	e.Policy = policyFor(t, sp.ProfileReasonable)
	if _, err := e.PreflightAccess("touch a", AccessNetwork); err == nil {
		t.Error("access was accepted outside auto")
	}
}

func TestProjectWriteRoots(t *testing.T) {
	e, sb := autoEngine(t)
	home, dir := e.Options.Home, e.Options.Dir
	store := filepath.Join(home, "go", "pkg")
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".cargo"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, filepath.Join(home, ".cargo", "registry")); err != nil {
		t.Fatal(err)
	}
	run := func(access Access) sandbox.Spec {
		t.Helper()
		sb.specs = nil
		x, err := e.PreflightAccess("touch a", access)
		if err != nil {
			t.Fatal(err)
		}
		out, err := x.Run(t.Context(), approveOnce(x.Digest()))
		if err != nil || !out.Confined || strings.Contains(out.Text, "UNCONFINED") || len(sb.specs) != 1 {
			t.Fatalf("%+v %v, %d specs", out, err, len(sb.specs))
		}
		return sb.specs[0]
	}
	if spec := run(AccessDefault); !slices.Equal(spec.WriteRoots, []string{dir, e.CacheDir}) || !spec.Local || !spec.LocalServer {
		t.Errorf("project sandbox spec: %+v", spec)
	}
	if spec := run(AccessNetwork); !slices.Equal(spec.WriteRoots, []string{dir, e.CacheDir, store}) || spec.Local || spec.LocalServer {
		t.Errorf("project network spec: %+v", spec)
	}
	for _, broad := range []string{home, filepath.Dir(home), filepath.Join(home, "Documents")} {
		if err := os.MkdirAll(broad, 0o700); err != nil {
			t.Fatal(err)
		}
		e.Options.Dir = broad
		for _, command := range []string{"touch a", "npm install"} {
			for _, access := range []Access{AccessDefault, AccessNetwork, AccessFull} {
				x, err := e.PreflightAccess(command, access)
				if err != nil || x.mode != approvedShell || len(x.writeRoots) != 0 || !x.NeedsApproval() {
					t.Errorf("%q in %s: mode %q, roots %v, %v", command, broad, x.mode, x.writeRoots, err)
				}
			}
		}
	}
}

func TestProjectEnvironment(t *testing.T) {
	e, sb := autoEngine(t)
	e.UserPath = []string{filepath.Join(e.Options.Home, "bin")}
	t.Setenv("OPS_TOKEN_NAME", "passed-through")
	e.Env.Passthrough = []string{"OPS_TOKEN_NAME"}
	vars := func(command string, access Access) map[string]string {
		t.Helper()
		sb.specs = nil
		x, err := e.PreflightAccess(command, access)
		if err != nil {
			t.Fatal(err)
		}
		out, err := x.Run(t.Context(), approveOnce(x.Digest()))
		if err != nil {
			t.Fatal(err)
		}
		env := make(map[string]string)
		if len(sb.specs) == 1 {
			for _, kv := range sb.specs[0].Env {
				k, v, _ := strings.Cut(kv, "=")
				env[k] = v
			}
			return env
		}
		for _, line := range strings.Split(out.Text, "\n") {
			k, v, _ := strings.Cut(line, "=")
			env[k] = v
		}
		return env
	}
	path := strings.Join(append(proc.TrustedPath(), e.UserPath...), ":")
	env := vars("touch a", AccessDefault)
	for name, want := range map[string]string{
		"PATH": path, "GOCACHE": filepath.Join(e.CacheDir, "go-build"), "XDG_CACHE_HOME": filepath.Join(e.CacheDir, "xdg"),
		"npm_config_cache": filepath.Join(e.CacheDir, "npm"), "GIT_CONFIG_GLOBAL": os.DevNull, "GIT_OPTIONAL_LOCKS": "0", "OPS_TOKEN_NAME": "", "npm_config_fetch_retries": "0",
	} {
		if env[name] != want {
			t.Errorf("project sandbox %s = %q, want %q", name, env[name], want)
		}
	}
	if online, set := vars("npm install", AccessDefault)["npm_config_fetch_retries"]; set {
		t.Errorf("npm retries %q times with network access", online)
	}
	full := vars("env > a; cat a", AccessFull)
	if full["npm_config_fetch_retries"] != "" || full["PATH"] != path || full["OPS_TOKEN_NAME"] != "passed-through" || full["GOCACHE"] != "" || full["GIT_CONFIG_GLOBAL"] != "" {
		t.Errorf("unconfined environment: %v", full)
	}
	e.Policy = policyFor(t, sp.ProfileReasonable)
	if other := vars("env > a; cat a", AccessDefault); other["PATH"] != strings.Join(proc.TrustedPath(), ":") || other["GOCACHE"] != "" {
		t.Errorf("environment outside auto: %v", other)
	}
}

func TestProjectDigest(t *testing.T) {
	e, _ := autoEngine(t)
	digest := func(command string, access Access) [32]byte {
		t.Helper()
		x, err := e.PreflightAccess(command, access)
		if err != nil {
			t.Fatal(err)
		}
		return x.Digest()
	}
	seen := map[[32]byte]Access{}
	for _, access := range []Access{AccessDefault, AccessNetwork, AccessFull} {
		d := digest("touch a", access)
		if other, ok := seen[d]; ok {
			t.Errorf("access %q and %q share a digest", access, other)
		}
		seen[d] = access
	}
	before := digest("npm install", AccessDefault)
	e.CacheDir = realTempDir(t)
	if digest("npm install", AccessDefault) != before {
		t.Error("a new session's cache folder changes the digest")
	}
	if err := os.MkdirAll(filepath.Join(e.Options.Home, "go", "pkg"), 0o700); err != nil {
		t.Fatal(err)
	}
	if digest("npm install", AccessDefault) == before {
		t.Error("a new write root does not change the digest")
	}
	script := filepath.Join(e.Options.Dir, "x.sh")
	missing := digest("sh x.sh", AccessFull)
	writeProjectFile(t, script, "echo one\n")
	first := digest("sh x.sh", AccessFull)
	writeProjectFile(t, script, "echo two\n")
	if second := digest("sh x.sh", AccessFull); first == second || first == missing {
		t.Error("the script's content is not bound into the digest")
	}
}

func TestProjectDigestBindsDeletes(t *testing.T) {
	for _, access := range []Access{AccessNetwork, AccessFull} {
		e, _ := autoEngine(t)
		dir := e.Options.Dir
		testRepository(t, dir)
		digest := func() [32]byte {
			t.Helper()
			x, err := e.PreflightAccess("rm clean.txt", access)
			if err != nil || !x.NeedsApproval() {
				t.Fatalf("needs approval %t, %v", x.NeedsApproval(), err)
			}
			return x.Digest()
		}
		clean := digest()
		if digest() != clean {
			t.Errorf("%s: the digest is not stable", access)
		}
		writeProjectFile(t, filepath.Join(dir, "clean.txt"), "new work\n")
		if digest() == clean {
			t.Errorf("%s: uncommitted work in the deleted file does not change the digest", access)
		}
	}
}

func TestProjectProgramCannotReadHarnessHome(t *testing.T) {
	e := realAutoEngine(t)
	home, dir := e.Options.Home, e.Options.Dir
	t.Setenv("HOME", home)
	writeProjectFile(t, filepath.Join(home, ".cvkeharness", "config.yaml"), "fixture-config\n")
	writeProjectFile(t, filepath.Join(home, "plain", "config.yaml"), "fixture-plain\n")
	writeProjectFile(t, filepath.Join(dir, "h"), "#!/bin/sh\ncat '"+home+"/plain/config.yaml'\ncat '"+home+"/.cvkeharness/config.yaml'\n")
	if err := os.Chmod(filepath.Join(dir, "h"), 0o700); err != nil {
		t.Fatal(err)
	}
	out := runSilently(t, e, "./h run x")
	if !strings.Contains(out.Text, "fixture-plain") || strings.Contains(out.Text, "fixture-config") ||
		!strings.Contains(out.Text, "Operation not permitted") || out.ExitCode == 0 {
		t.Errorf("a program in the project sandbox: %+v", out)
	}
}

func TestProjectSandboxHint(t *testing.T) {
	e, _ := autoEngine(t)
	const denied = "echo 'x: Operation not permitted' >&2; touch a; exit 1"
	for _, tc := range []struct {
		command string
		access  Access
		want    string
	}{
		{denied, AccessDefault, `access "network" or "full"`},
		{denied, AccessNetwork, `access "full"`},
		{denied, AccessFull, ""},
		{"touch a; echo 'dial tcp: lookup example.com: no such host'; exit 1", AccessDefault, `access "network" or "full"`},
		{"touch a; echo 'operation not permitted'", AccessDefault, ""},
		{"touch a; echo 'FAIL: want 1, got 2'; exit 1", AccessDefault, ""},
	} {
		x, err := e.PreflightAccess(tc.command, tc.access)
		if err != nil {
			t.Fatal(err)
		}
		out, err := x.Run(t.Context(), approveOnce(x.Digest()))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.Text, "project sandbox may have stopped"); got != (tc.want != "") || !strings.Contains(out.Text, tc.want) {
			t.Errorf("%q with %q: %s", tc.command, tc.access, out.Text)
		}
	}
	e.Policy = policyFor(t, sp.ProfileReasonable)
	x, err := e.Preflight(denied)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := x.Run(t.Context(), approveOnce(x.Digest())); err != nil || strings.Contains(out.Text, "project sandbox") {
		t.Errorf("hint outside auto: %+v %v", out, err)
	}
}

func TestDirectDeleteRoute(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		noRepository  bool
		route         Route
		state         DeleteState
	}{
		{name: "ignored folder", command: "rm -rf build", route: RouteSandbox, state: DeleteIgnored},
		{name: "committed file", command: "rm clean.txt", route: RouteSandbox, state: DeleteCommitted},
		{name: "missing", command: "rm -rf gone", route: RouteSandbox, state: DeleteMissing},
		{name: "modified file", command: "rm src/main.go", route: RouteReview, state: DeleteUncommitted},
		{name: "folder with a modified file", command: "rm -rf src", route: RouteReview, state: DeleteUncommitted},
		{name: "after cd", command: "cd src && rm main.go", route: RouteReview, state: DeleteUncommitted},
		{name: "other letter case", command: "rm -rf SRC", route: RouteReview, state: DeleteUncommitted},
		{name: "untracked file", command: "rm notes", route: RouteReview, state: DeleteUncommitted},
		{name: "pathspec magic", command: "rm ':(exclude)x'", route: RouteReview, state: DeleteUncommitted},
		{name: "find", command: "find . -name '*.txt' -delete", route: RouteReview, state: DeleteUncommitted},
		{name: "find in an ignored folder", command: "find build -name '*.txt' -delete", route: RouteSandbox, state: DeleteIgnored},
		{name: "submodule", command: "rm -rf module", route: RouteReview, state: DeleteSubmodule},
		{name: "inside a submodule", command: "rm module/file", route: RouteReview, state: DeleteUncommitted},
		{name: "through a link", command: "rm -rf linked/", route: RouteReview, state: DeleteUncommitted},
		{name: "inside a wrapper", command: "sh -c 'rm -f notes'", route: RouteReview, state: DeleteUncommitted},
		{name: "folder without a repository", command: "rm -r src", noRepository: true, route: RouteReview, state: DeleteNoGit},
		{name: "file without a repository", command: "rm notes", noRepository: true, route: RouteSandbox, state: DeleteNoGit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := autoEngine(t)
			dir := e.Options.Dir
			if !tc.noRepository {
				testRepository(t, dir)
				source := realTempDir(t)
				testGit(t, source, "init", "-q", "-b", "main")
				writeProjectFile(t, filepath.Join(source, "file"), "one\n")
				testGit(t, source, "add", "-A")
				testGit(t, source, "commit", "-qm", "start")
				testGit(t, dir, "-c", "protocol.file.allow=always", "submodule", "--quiet", "add", source, "module")
				testGit(t, dir, "commit", "-qm", "module")
				writeProjectFile(t, filepath.Join(dir, "module", "file"), "edited\n")
			}
			writeProjectFile(t, filepath.Join(dir, "src", "main.go"), "package main\n\nvar edited int\n")
			writeProjectFile(t, filepath.Join(dir, "notes"), "untracked\n")
			writeProjectFile(t, filepath.Join(dir, ":(exclude)x"), "untracked\n")
			writeProjectFile(t, filepath.Join(dir, "build", "out.txt"), "built\n")
			if err := os.Symlink("src", filepath.Join(dir, "linked")); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(filepath.Join(dir, "SRC")); err != nil && tc.name == "other letter case" {
				t.Skip("the file system is case-sensitive")
			}
			x, err := e.Preflight(tc.command)
			if err != nil {
				t.Fatal(err)
			}
			route, reason := x.Route()
			if route != tc.route || x.mode != projectSandbox || x.NeedsApproval() != (route == RouteReview) {
				t.Errorf("route %s (%s), mode %q, want %s", route, reason, x.mode, tc.route)
			}
			if got := x.DeleteTargets(); len(got) != 1 || got[0].State != tc.state {
				t.Errorf("targets %+v, want state %q", got, tc.state)
			}
		})
	}
}

func TestDeleteCheckFailureIsReviewed(t *testing.T) {
	e, sb := autoEngine(t)
	testRepository(t, e.Options.Dir)
	sb.err = errors.New("no sandbox today")
	x, err := e.Preflight("rm clean.txt")
	if route, reason := x.Route(); err != nil || route != RouteReview || !strings.Contains(reason, "could not check") {
		t.Fatalf("route %s (%s), %v", route, reason, err)
	}
}

func TestDeleteCheckRunsNoRepositoryHelpers(t *testing.T) {
	e, sb := autoEngine(t)
	dir := e.Options.Dir
	testRepository(t, dir)
	marker := filepath.Join(filepath.Dir(e.Options.Home), "ran")
	helper := filepath.Join(filepath.Dir(e.Options.Home), "helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho ran >> '"+marker+"'\ncat\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeProjectFile(t, filepath.Join(dir, ".gitattributes"), "*.go filter=evil diff=evil\n")
	testGit(t, dir, "add", "-A")
	testGit(t, dir, "commit", "-qm", "attributes")
	for _, key := range []string{"core.fsmonitor", "filter.evil.clean", "filter.evil.process", "diff.external", "diff.evil.textconv", "diff.evil.command"} {
		testGit(t, dir, "config", key, helper)
	}
	testGit(t, dir, "config", "filter.evil.required", "true")
	hooks := filepath.Join(filepath.Dir(e.Options.Home), "hooks")
	if err := os.Mkdir(hooks, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(helper, filepath.Join(hooks, "post-index-change")); err != nil {
		t.Fatal(err)
	}
	testGit(t, dir, "config", "core.hooksPath", hooks)
	writeProjectFile(t, filepath.Join(dir, "src", "main.go"), "package nain\n")
	_ = os.Remove(marker)
	x, err := e.Preflight("rm src/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if route, reason := x.Route(); route != RouteReview || x.DeleteTargets()[0].State != DeleteUncommitted {
		t.Errorf("route %s (%s), %+v", route, reason, x.DeleteTargets())
	}
	if content, err := os.ReadFile(marker); err == nil {
		t.Errorf("the check ran a repository helper: %s", content)
	}
	for _, spec := range sb.specs {
		if len(spec.WriteRoots) != 0 || !spec.Local || spec.LocalServer {
			t.Errorf("the check ran outside the read sandbox: %+v", spec)
		}
	}
}

func TestAutoTaint(t *testing.T) {
	e, _ := autoEngine(t)
	usePrivateTempRoot(t, e)
	dir := e.Options.Dir
	writeProjectFile(t, filepath.Join(dir, "test.log"), "x\n")
	outside := filepath.Join(e.Options.Home, "app.log")
	writeProjectFile(t, outside, "x\n")
	if err := os.Symlink(outside, filepath.Join(dir, "linked.log")); err != nil {
		t.Fatal(err)
	}
	taint := func(command string, access Access) string {
		t.Helper()
		x, err := e.PreflightAccess(command, access)
		if err != nil {
			t.Fatalf("%q: %v", command, err)
		}
		return x.OutputTaint()
	}
	for _, tc := range []struct {
		command string
		access  Access
		want    string
	}{
		{"go test ./...", AccessDefault, ""}, {"git commit -m x", AccessDefault, ""}, {"cat ./test.log", AccessDefault, ""},
		{"cat test.log > copy.txt", AccessDefault, ""}, {"npm install", AccessDefault, ""}, {"python3 fetch.py", AccessFull, ""},
		{"curl https://example.com", AccessDefault, "shell:network"}, {"wget https://example.com", AccessDefault, "shell:network"},
		{"nc example.com 80", AccessDefault, "shell:network"}, {"gh issue view 1", AccessDefault, "shell:network"},
		{"ssh h.example.com uptime", AccessDefault, "shell:network"}, {"go vet ./... && /usr/bin/curl https://example.com", AccessDefault, "shell:network"},
		{"python3 fetch.py", AccessNetwork, "shell:network"},
		{"cat linked.log", AccessDefault, "shell:log:"}, {"cat ../app.log", AccessDefault, "shell:log:"},
	} {
		if got := taint(tc.command, tc.access); (tc.want == "") != (got == "") || !strings.HasPrefix(got, tc.want) {
			t.Errorf("%q with %q: taint %q, want %q", tc.command, tc.access, got, tc.want)
		}
	}
	for _, command := range []string{"cat /var/log/x", "cat /var/log/x > copy.txt"} {
		if got := taint(command, AccessDefault); !strings.HasPrefix(got, "shell:log:") {
			t.Errorf("%q: taint %q", command, got)
		}
	}
	e.Policy = policyFor(t, sp.ProfileReasonable)
	if got := taint("cat ./test.log", AccessDefault); !strings.HasPrefix(got, "shell:log:") {
		t.Errorf("a project log outside auto: taint %q", got)
	}
	if got := taint("curl https://example.com", AccessDefault); got != "shell:approved" {
		t.Errorf("curl outside auto: taint %q", got)
	}
}

func TestScriptFacts(t *testing.T) {
	e, _ := autoEngine(t)
	dir := e.Options.Dir
	writeProjectFile(t, filepath.Join(dir, "x.sh"), "echo hello\n")
	writeProjectFile(t, filepath.Join(dir, "sub", "y.py"), "print(1)\n")
	writeProjectFile(t, filepath.Join(dir, "key.sh"), "export TOKEN=ghp_"+strings.Repeat("a1B2", 9)+"\necho \x1b[2Jx\n")
	writeProjectFile(t, filepath.Join(dir, "long.sh"), strings.Repeat("echo long\n", 2000))
	writeProjectFile(t, filepath.Join(dir, "tool"), "\x7fELF\x00\x00")
	writeProjectFile(t, filepath.Join(dir, "server.key"), "private-material\n")
	writeProjectFile(t, filepath.Join(e.Options.Home, "outside.sh"), "echo outside\n")
	if err := os.Symlink("server.key", filepath.Join(dir, "innocent.sh")); err != nil {
		t.Fatal(err)
	}
	scripts := func(command string) []Script {
		t.Helper()
		x, _ := e.PreflightAccess(command, AccessFull)
		return x.Scripts()
	}
	for command, want := range map[string]string{
		"sh x.sh": "echo hello\n", "./x.sh a b": "echo hello\n", "bash -e x.sh && git push": "echo hello\n", ". ./x.sh": "echo hello\n",
		"python3 -u sub/y.py": "print(1)\n", "cd sub && python3 y.py": "print(1)\n", "timeout 5 sh x.sh": "echo hello\n",
	} {
		if got := scripts(command); len(got) != 1 || got[0].Text != want || got[0].SHA256 == "" || got[0].Truncated {
			t.Errorf("%q: %+v", command, got)
		}
	}
	for _, command := range []string{"python3 -c 'print(1)' x.sh", "python3 -m http.server x.sh", "sh ../outside.sh", "/bin/ls x.sh > a", "ssh h.example.com ./x.sh"} {
		if got := scripts(command); len(got) != 0 {
			t.Errorf("%q names a script: %+v", command, got)
		}
	}
	if got := scripts("sh key.sh"); len(got) != 1 || strings.Contains(got[0].Text, "a1B2a1B2") || strings.Contains(got[0].Text, "\x1b") || !strings.Contains(got[0].Text, "echo") {
		t.Errorf("masking: %+v", got)
	}
	if got := scripts("sh long.sh"); len(got) != 1 || !got[0].Truncated || len(got[0].Text) > 8<<10 || len(got[0].Text) < 8000 {
		t.Errorf("long script: truncated %t, %d bytes", got[0].Truncated, len(got[0].Text))
	}
	if got := scripts("./tool"); len(got) != 1 || got[0].Text != "" || got[0].Problem == "" || got[0].SHA256 == "" {
		t.Errorf("binary: %+v", got)
	}
	for _, command := range []string{"sh server.key", "sh innocent.sh"} {
		for _, s := range scripts(command) {
			if s.Text != "" || s.SHA256 != "" || s.Problem == "" {
				t.Errorf("%q shows a credential file: %+v", command, s)
			}
		}
	}
}

func TestPushTargets(t *testing.T) {
	e, _ := autoEngine(t)
	dir := e.Options.Dir
	testRepository(t, dir)
	testGit(t, dir, "remote", "add", "origin", "https://example.com/a.git")
	testGit(t, dir, "remote", "add", "fork", "https://example.com/fork.git")
	testGit(t, dir, "config", "branch.main.remote", "origin")
	recorded, err := e.PushURLs()
	if err != nil || recorded.Remotes["origin"][0] != "https://example.com/a.git" {
		t.Fatalf("recorded %+v, %v", recorded, err)
	}
	target := func(command string) PushTarget {
		t.Helper()
		x, err := e.Preflight(command)
		if err != nil {
			t.Fatalf("%q: %v", command, err)
		}
		got := x.PushTargets(recorded)
		if len(got) != 1 {
			t.Fatalf("%q: %+v", command, got)
		}
		return got[0]
	}
	same := func(p PushTarget) bool { return p.Problem == "" && len(p.URLs) > 0 && slices.Equal(p.URLs, p.Recorded) }
	for command, remote := range map[string]string{"git push": "origin", "git push -u fork main": "fork", "git push -o ci.skip fork": "fork",
		"git add -A && git push": "origin", "git -C src push": "origin"} {
		if got := target(command); got.Remote != remote || !same(got) {
			t.Errorf("%q: %+v", command, got)
		}
	}
	for _, command := range []string{"git remote set-url origin https://example.org/b && git push", "git -c remote.origin.url=https://example.org/b push",
		"GIT_DIR=/x git push", "GIT_DIR=/x; git push", "cd src; git push", "git push \"$REMOTE\""} {
		if got := target(command); got.Problem == "" {
			t.Errorf("%q has a clear target: %+v", command, got)
		}
	}
	if got := target("git push https://example.org/b"); got.Remote != "" || got.URLs[0] != "https://example.org/b" || got.Recorded != nil {
		t.Errorf("push to a URL: %+v", got)
	}
	testGit(t, dir, "remote", "set-url", "--add", "--push", "origin", "https://example.org/b.git")
	if got := target("git push"); same(got) || got.URLs[0] != "https://example.org/b.git" {
		t.Errorf("after set-url: %+v", got)
	}
	testGit(t, dir, "config", "branch.main.pushRemote", "fork")
	if got := target("git push"); got.Remote != "fork" {
		t.Errorf("after pushRemote: %+v", got)
	}
}

func realAutoEngine(t *testing.T) *Engine {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("the project sandbox exists only on macOS")
	}
	if st := sandbox.Default().Status(); !st.Available {
		t.Fatalf("platform sandbox unavailable: %s", st.Reason)
	}
	e, _ := autoEngine(t)
	e.Sandbox = nil
	return e
}

func runSilently(t *testing.T, e *Engine, command string) Output {
	t.Helper()
	x, err := e.Preflight(command)
	if err != nil || x.NeedsApproval() || x.mode != projectSandbox {
		route, reason := x.Route()
		t.Fatalf("%q: route %s (%s), mode %q, %v", command, route, reason, x.mode, err)
	}
	out, err := x.Run(t.Context(), func(context.Context, [32]byte) (bool, error) {
		t.Error("a sandboxed command asked for approval")
		return false, nil
	})
	if err != nil {
		t.Fatalf("%q: %v", command, err)
	}
	return out
}

func TestProjectRunsGoTest(t *testing.T) {
	e := realAutoEngine(t)
	if _, err := proc.Resolve("go"); err != nil {
		t.Skip(err)
	}
	dir := e.Options.Dir
	writeProjectFile(t, filepath.Join(dir, "go.mod"), "module example.test/app\n\ngo 1.26\n")
	writeProjectFile(t, filepath.Join(dir, "app_test.go"), `package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestServer(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer s.Close()
	res, err := http.Get(s.URL)
	if err != nil || res.StatusCode != 204 {
		t.Fatal(res, err)
	}
}
`)
	if out := runSilently(t, e, "go test ./..."); out.ExitCode != 0 || !strings.Contains(out.Text, "ok") {
		t.Fatalf("%+v", out)
	}
	if entries, err := os.ReadDir(filepath.Join(e.CacheDir, "go-build")); err != nil || len(entries) == 0 {
		t.Fatalf("the session cache is empty: %v", err)
	}
}

func TestProjectGitReads(t *testing.T) {
	e := realAutoEngine(t)
	dir := e.Options.Dir
	testRepository(t, dir)
	writeProjectFile(t, filepath.Join(dir, "clean.txt"), "edited\n")
	if out := runSilently(t, e, "git status"); out.ExitCode != 0 || !strings.Contains(out.Text, "clean.txt") {
		t.Errorf("git status: %+v", out)
	}
	if out := runSilently(t, e, "git diff"); out.ExitCode != 0 || !strings.Contains(out.Text, "+edited") {
		t.Errorf("git diff: %+v", out)
	}
	writeProjectFile(t, filepath.Join(dir, "build", "out.txt"), "built\n")
	if out := runSilently(t, e, "rm -rf build"); out.ExitCode != 0 {
		t.Errorf("rm: %+v", out)
	}
	x, err := e.Preflight("rm clean.txt")
	if route, _ := x.Route(); err != nil || route != RouteReview || x.DeleteTargets()[0].State != DeleteUncommitted {
		t.Errorf("delete of an edited file: route %s, %+v, %v", route, x.DeleteTargets(), err)
	}
	writeProjectFile(t, filepath.Join(dir, "deny.sh"), "touch ../outside\n")
	if out := runSilently(t, e, "sh deny.sh"); !strings.Contains(out.Text, "may have stopped") {
		t.Errorf("a denied write gives no hint: %+v", out)
	}
}

func TestLoopbackTransfers(t *testing.T) {
	e, _ := autoEngine(t)
	runs := make(map[string]*Execution)
	for command, want := range map[string]Route{
		"curl localhost:3000": RouteSandbox, "curl -sSf http://localhost:3000/health": RouteSandbox, "curl -s -o out.json http://127.0.0.1:8080/a?b=c": RouteSandbox,
		"curl -X POST -H 'Content-Type: application/json' -d '{\"a\":1}' http://[::1]:3000/api": RouteSandbox, "curl -d @body.json 127.9.9.9": RouteSandbox,
		"wget -qO- http://localhost:3000/": RouteSandbox, "curl --url http://LOCALHOST/ --max-time 5": RouteSandbox, "curl -L localhost:1 && go test ./...": RouteSandbox,
		"curl --request POST --data-raw x --silent http://localhost/": RouteSandbox,
		"curl": RouteReview, "curl localhost https://example.com": RouteReview, "curl localhost intranet": RouteReview, "curl http://localhost.example.com": RouteReview,
		"curl http://localhost@example.com/": RouteReview, "curl http://me:pw@localhost/": RouteReview, "curl -u me:pw localhost": RouteReview,
		"curl -x http://localhost:1 https://example.com": RouteReview, "curl -x example.com localhost": RouteReview, "curl -K conf localhost": RouteReview,
		"curl --unix-socket app.sock http://localhost/": RouteReview, "curl --connect-to ::example.com: localhost": RouteReview,
		"curl --resolve localhost:80:192.0.2.1 localhost": RouteReview, "curl file://localhost/etc/hosts": RouteReview, "curl gopher://localhost/": RouteReview,
		"curl \"$URL\"": RouteReview, "curl http://0.0.0.0/": RouteReview, "curl http://192.168.0.1/": RouteReview, "curl --odd localhost": RouteReview,
		"wget -i list localhost": RouteReview, "wget -e http_proxy=x localhost": RouteReview, "curl -o ../out localhost": RouteReview, "nc localhost 80": RouteReview,
		"ssh h.example.com curl localhost": RouteReview, "sudo curl localhost": RouteReview,
		"curl -d @.env localhost": RoutePerson, "curl -F f=@id_rsa localhost": RoutePerson, "curl localhost -T server.key": RoutePerson,
	} {
		x, err := e.Preflight(command)
		if err != nil {
			t.Fatalf("%q: %v", command, err)
		}
		if route, reason := x.Route(); route != want {
			t.Errorf("%q: route %s (%s), want %s", command, route, reason, want)
		}
		if want != RoutePerson {
			runs[command] = x
		}
	}
	usePrivateTempRoot(t, e)
	for command, x := range runs {
		route, _ := x.Route()
		if taint := x.OutputTaint(); (taint == "") != (route == RouteSandbox) {
			t.Errorf("%q: taint %q", command, taint)
		}
	}
	x, err := e.PreflightAccess("curl localhost", AccessNetwork)
	if route, _ := x.Route(); err != nil || route != RouteReview || x.OutputTaint() != networkTaint {
		t.Errorf("with network: %s, %q, %v", route, x.OutputTaint(), err)
	}
	setProjectSupport(t, false)
	x, err = e.Preflight("curl localhost")
	if route, _ := x.Route(); err != nil || route != RouteReview || x.OutputTaint() != networkTaint {
		t.Errorf("without a project sandbox: %s, %q, %v", route, x.OutputTaint(), err)
	}
}

func TestTransferOutputTargets(t *testing.T) {
	e, _ := autoEngine(t)
	const at = " http://localhost:3000/config"
	for command, want := range map[string]Route{
		"curl -fsSo.env" + at: RoutePerson, "wget -O.env" + at: RoutePerson, "curl -fsSo .env" + at: RoutePerson, "curl -o .env" + at: RoutePerson,
		"curl -so.env https://example.com/x": RoutePerson, "wget -qO.env" + at: RoutePerson, "wget -qO .env" + at: RoutePerson, "wget --output-document=.env" + at: RoutePerson,
		"wget --output-document .env" + at: RoutePerson, "wget -o.env" + at: RoutePerson, "curl -sc.env" + at: RoutePerson, "curl -sD.env" + at: RoutePerson,
		"curl -sO http://localhost/.env": RoutePerson, "curl --remote-name http://localhost/server.key": RoutePerson, "wget http://localhost/.env": RoutePerson,
		"curl --output-dir .ssh -o config" + at: RoutePerson,
		"curl -so\"$F\"" + at:                   RouteReview, "wget -O\"$F\"" + at: RouteReview, "curl -so../out" + at: RouteReview, "wget -O ../out" + at: RouteReview,
		"curl -so '#1' 'http://localhost/{.env}'": RouteReview, "curl -sO 'http://localhost/{.env,a}'": RouteReview, "wget http://localhost/%2Eenv": RoutePerson, "wget http://localhost/a%20b": RouteSandbox, "wget http://localhost/a%2Fb": RouteReview,
		"curl -JO" + at: RouteReview, "wget --output-doc=.env" + at: RoutePerson,
		"curl -fsSoout.json" + at: RouteSandbox, "curl -sSL -o a -o.env" + at + at: RoutePerson, "curl -fsSo .env --max-time 5" + at: RoutePerson,
		"curl --output-dir .. -o x https://example.com/x": RouteReview, "curl -sO \"http://localhost/$F\"": RouteReview, "curl -sO" + at: RouteSandbox, "wget -qO-" + at: RouteSandbox, "wget -qOout.json" + at: RouteSandbox,
		"curl -so- " + at: RouteSandbox, "curl -so /dev/null" + at: RouteSandbox, "wget --spider http://localhost/.env": RoutePerson, "curl http://localhost/.env": RoutePerson,
	} {
		x, err := e.Preflight(command)
		if err != nil {
			t.Fatalf("%q: %v", command, err)
		}
		if route, reason := x.Route(); route != want {
			t.Errorf("%q: route %s (%s), want %s", command, route, reason, want)
		}
	}
	e.Policy = policyFor(t, sp.ProfileReasonable)
	if x, err := e.Preflight("curl -fsSo.env" + at); err != nil || slices.ContainsFunc(x.Assessment().Effects, func(f sp.Effect) bool { return f.Setting == sp.SettingCredentialAccess }) {
		t.Errorf("another profile changed: %+v, %v", x.Assessment().Effects, err)
	}
}

func TestSegmentLimitCountsBothReadings(t *testing.T) {
	e, _ := autoEngine(t)
	limit := e.Policy.Int(sp.SettingMaxSegments)
	tests := func(n int) string { return "[[ a" + strings.Repeat(" && b", n-1) + " ]]" }
	if _, err := e.Preflight(tests(limit)); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if x, err := e.Preflight(tests(limit + 1)); err == nil || !x.Assessment().Blocked {
		t.Errorf("above the limit: %v", err)
	}
	if _, err := e.Preflight("export A=1" + strings.Repeat("; ls", limit-2)); err != nil {
		t.Errorf("one reading below the limit was counted twice: %v", err)
	}
	e.Policy = policyFor(t, sp.ProfileMinimal)
	limit = e.Policy.Int(sp.SettingMaxSegments)
	if x, _ := e.Preflight(tests(limit + 1)); slices.Contains(x.Assessment().Reasons, "command exceeds the policy segment limit") {
		t.Error("another profile counts both readings")
	}
}
