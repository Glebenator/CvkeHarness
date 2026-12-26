//go:build darwin

// Tests the macOS project-write sandbox: write roots, .git, credentials, networking, and handoffs.

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
)

const tierAGolden = "testdata/tier_a_profile.golden"

func TestTierAProfileUnchangedWithoutWriteRoots(t *testing.T) {
	var b strings.Builder
	for _, mode := range []struct{ local, loopback bool }{{false, false}, {true, false}, {true, true}} {
		args, _, err := buildSeatbeltArgs(seatbeltProfileConfig{
			TempDir: "/private/nonexistent/tmp", TempDirLexical: "/nonexistent/tmp",
			Homes: []string{"/nonexistent/home"}, HostTempDirs: []string{"/nonexistent/host"},
			Local: mode.local, Loopback: mode.loopback,
		})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "== local=%t loopback=%t\n%s\n", mode.local, mode.loopback, strings.Join(args, "\n"))
	}
	if os.Getenv("CVKE_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(tierAGolden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tierAGolden, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(tierAGolden)
	if err != nil {
		t.Fatal(err)
	}
	if b.String() != string(want) {
		t.Fatalf("the Tier A profile changed; got:\n%s", b.String())
	}
}

func projectSpec(t *testing.T, root string, argv ...string) Spec {
	t.Helper()
	if st := Default().Status(); !st.Available {
		darwinControlFailed(t, "seatbelt sandbox unavailable: %s", st.Reason)
	}
	return Spec{
		Tier: TierA, Argv: argv, Dir: root, Env: tierAEnv(t, nil),
		WriteRoots: []string{root}, Local: true, LocalServer: true,
	}
}

func runSpec(t *testing.T, spec Spec) *proc.Result {
	t.Helper()
	prep, err := Default().Prepare(t.Context(), spec)
	if err != nil {
		t.Fatalf("Prepare(%v): %v", spec.Argv, err)
	}
	defer prep.Cleanup()
	res, err := proc.Run(t.Context(), proc.Options{Tier: proc.TierA, Timeout: 2 * time.Minute}, prep.Cmd)
	if err != nil {
		t.Fatalf("run %v: %v", spec.Argv, err)
	}
	if res.ExitCode() == 65 && strings.Contains(string(res.Stderr), "sandbox-exec") {
		t.Fatalf("profile rejected: %s", res.Stderr)
	}
	return res
}

func projectShell(t *testing.T, root, script string) *proc.Result {
	t.Helper()
	return runSpec(t, projectSpec(t, root, "/bin/sh", "-c", script))
}

func wantAllowed(t *testing.T, root, script string) {
	t.Helper()
	if res := projectShell(t, root, script); res.ExitCode() != 0 {
		t.Errorf("%q failed: exit %d, stderr %s", script, res.ExitCode(), res.Stderr)
	}
}

func wantDenied(t *testing.T, root, script string) {
	t.Helper()
	res := projectShell(t, root, script)
	if res.ExitCode() == 0 || !strings.Contains(string(res.Stderr), "Operation not permitted") {
		t.Errorf("%q was not denied: exit %d, stdout %s, stderr %s", script, res.ExitCode(), res.Stdout, res.Stderr)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func wantContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Errorf("%s = %q, %v; want %q", path, got, err, want)
	}
}

func gitProject(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "project")
	for _, dir := range []string{root, filepath.Join(root, "sub/nested")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("/usr/bin/git", "init", "-q", dir).CombinedOutput(); err != nil {
			t.Fatalf("git init: %v %s", err, out)
		}
	}
	return root
}

func TestProjectWrite(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "project")
	writeTestFile(t, filepath.Join(root, "old"), "one\n")
	writeTestFile(t, filepath.Join(base, "beside"), "keep")

	wantAllowed(t, root, `mkdir -p a/b && echo x > a/b/new && echo two >> old && mv a/b/new a/moved && rm -r a/b && ln old hard && ln -s old soft`)
	wantContent(t, filepath.Join(root, "old"), "one\ntwo\n")
	wantContent(t, filepath.Join(root, "a/moved"), "x\n")
	wantAllowed(t, root, `echo x > "$TMPDIR/scratch" && rm old`)

	wantDenied(t, root, `echo x > ../new`)
	wantDenied(t, root, `echo x > ../beside`)
	wantDenied(t, root, `rm ../beside`)
	wantDenied(t, root, `mv ../beside .`)
	wantDenied(t, root, `mkdir ../project2`)
	wantDenied(t, root, `mv "$PWD" "$TMPDIR/gone"`)
	wantContent(t, filepath.Join(base, "beside"), "keep")

	res := projectShell(t, root, `echo out; echo x > ../new || exit 7`)
	if res.ExitCode() != 7 || string(res.Stdout) != "out\n" || !strings.Contains(string(res.Stderr), "Operation not permitted") {
		t.Errorf("exit %d, stdout %q, stderr %q", res.ExitCode(), res.Stdout, res.Stderr)
	}
}

func TestProjectWriteSeveralRoots(t *testing.T) {
	root, cache := t.TempDir(), t.TempDir()
	spec := projectSpec(t, root, "/bin/sh", "-c", `echo x > a && echo x > "$1/b"`, "sh", cache)
	spec.WriteRoots = append(spec.WriteRoots, cache)
	if res := runSpec(t, spec); res.ExitCode() != 0 {
		t.Fatalf("exit %d: %s", res.ExitCode(), res.Stderr)
	}
}

func TestProjectWriteGit(t *testing.T) {
	root := gitProject(t)
	for _, script := range []string{
		`echo x > .git/hooks/pre-commit`,
		`echo x > .GIT/hooks/x`,
		`echo x > sub/nested/.git/hooks/x`,
		`echo x >> .git/config`,
		`mv .git g2`,
		`mv .git/hooks h2`,
		`rm -rf .git`,
		`mv sub sub2 && echo x > sub2/nested/.git/hooks/x`,
		`mkdir -p new/.git`,
		`mkdir -p new/.Git`,
		`echo x > new-file && mv new-file .git/hooks/pre-commit`,
		`mkdir d; mv d new/.git`,
		`echo "gitdir: x" > .git2 && mkdir -p w && mv .git2 w/.git`,
		`ln -s .git/hooks link && echo x > link/pre-commit`,
		`ln .git/config linked-config`,
		`ln -s /tmp w2/.git || ln -s /tmp .git/l`,
		`chmod 777 .git/config`,
		`mkdir -p "$TMPDIR/r/.git"`,
	} {
		wantDenied(t, root, script)
	}
	wantAllowed(t, root, `echo x > .gitignore && echo x > .gitattributes && mkdir -p .github/workflows && echo x > .github/workflows/a.yml`)
	for _, dir := range []string{".git", "sub2/nested/.git"} {
		for _, hook := range []string{"pre-commit", "x"} {
			if _, err := os.Lstat(filepath.Join(root, dir, "hooks", hook)); err == nil {
				t.Errorf("%s/hooks/%s was created", dir, hook)
			}
		}
	}
}

func TestProjectWriteGitFile(t *testing.T) {
	root := t.TempDir()
	const pointer = "gitdir: /nonexistent/worktree\n"
	writeTestFile(t, filepath.Join(root, ".git"), pointer)
	writeTestFile(t, filepath.Join(root, "module/.git"), pointer)
	for _, script := range []string{
		`echo "gitdir: evil" > .git`,
		`rm -f .git`,
		`rm -f module/.git`,
		`mv .git old`,
		`echo x > n && mv -f n module/.git`,
		`mkdir -p other && echo "gitdir: evil" > other/.git`,
		`ln .git alias`,
	} {
		wantDenied(t, root, script)
	}
	wantContent(t, filepath.Join(root, ".git"), pointer)
	wantContent(t, filepath.Join(root, "module/.git"), pointer)
}

func TestProjectKeepsRepositoryMovedToTemp(t *testing.T) {
	root := gitProject(t)
	prep, err := Default().Prepare(t.Context(), projectSpec(t, root, "/bin/sh", "-c", `mv sub "$TMPDIR/sub"`))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(prep.TempDir) })
	res, err := proc.Run(t.Context(), proc.Options{Tier: proc.TierA, Timeout: time.Minute}, prep.Cmd)
	if err != nil || res.ExitCode() != 0 {
		t.Fatalf("move: %v, exit %d, %s", err, res.ExitCode(), res.Stderr)
	}
	prep.Cleanup()
	if _, err := os.Stat(filepath.Join(prep.TempDir, "sub/nested/.git/HEAD")); err != nil {
		t.Fatalf("cleanup deleted a repository: %v", err)
	}
	old := time.Now().Add(-2 * staleTempAge)
	if err := os.Chtimes(prep.TempDir, old, old); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(prep.TempDir)
	sweepMu.Lock()
	delete(lastSweep, parent)
	sweepMu.Unlock()
	sweepStaleTierATempDirs(parent)
	if _, err := os.Stat(filepath.Join(prep.TempDir, "sub/nested/.git/HEAD")); err != nil {
		t.Fatalf("the stale sweep deleted a repository: %v", err)
	}

	plain, err := Default().Prepare(t.Context(), projectSpec(t, root, "/usr/bin/true"))
	if err != nil {
		t.Fatal(err)
	}
	plain.Cleanup()
	if _, err := os.Stat(plain.TempDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private temp folder survived cleanup: %v", err)
	}
}

func TestProjectWriteSymlinks(t *testing.T) {
	base := t.TempDir()
	root, outside := filepath.Join(base, "real"), filepath.Join(base, "outside")
	writeTestFile(t, filepath.Join(root, "a"), "a")
	writeTestFile(t, filepath.Join(outside, "f"), "keep")
	link := filepath.Join(base, "link")
	for name, target := range map[string]string{link: root, filepath.Join(root, "out"): outside, filepath.Join(root, "outfile"): filepath.Join(outside, "f")} {
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	wantAllowed(t, link, `echo x > b && echo x > "$PWD/c"`)
	wantDenied(t, root, `echo x > out/new`)
	wantDenied(t, root, `echo x > outfile`)
	wantDenied(t, root, `rm out/f`)
	wantDenied(t, root, `ln `+outside+`/f hard`)
	wantDenied(t, root, `ln `+outside+`/f "$TMPDIR/hard"`)
	wantContent(t, filepath.Join(outside, "f"), "keep")
}

func TestProjectWriteRootRefused(t *testing.T) {
	home := filepath.Join(t.TempDir(), "users", "me")
	if err := os.MkdirAll(filepath.Join(home, "code"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, "file")
	writeTestFile(t, file, "x")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	realHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	env := append(tierAEnv(t, nil), "HOME="+home)
	for _, root := range []string{
		"/", "", "relative", file, filepath.Join(home, "missing"), home, home + "/code/..", filepath.Dir(home), link,
		strings.ToUpper(home), realHome, filepath.Dir(realHome), "/System/Volumes/Data", "/System/Volumes/Data" + realHome,
	} {
		spec := Spec{Tier: TierA, Argv: []string{"/usr/bin/true"}, Env: env, WriteRoots: []string{root}, Local: true}
		if prep, err := Default().Prepare(t.Context(), spec); err == nil {
			prep.Cleanup()
			t.Errorf("write root %q was accepted", root)
		} else if errors.Is(err, ErrUnavailable) {
			t.Skip(err)
		}
	}
	spec := projectSpec(t, filepath.Join(home, "code"), "/usr/bin/touch", "x")
	spec.Env = env
	if res := runSpec(t, spec); res.ExitCode() != 0 {
		t.Fatalf("a project below home failed: %s", res.Stderr)
	}
}

const localServerHelper = `package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Println("listen:", err)
		os.Exit(1)
	}
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Write([]byte("hi"))
			c.Close()
		}
	}()
	c, err := net.DialTimeout("tcp", l.Addr().String(), 5*time.Second)
	if err != nil {
		fmt.Println("dial:", err)
		os.Exit(1)
	}
	b := make([]byte, 2)
	if _, err := c.Read(b); err != nil {
		fmt.Println("read:", err)
		os.Exit(1)
	}
	fmt.Println(string(b))
	for _, a := range []string{"192.0.2.1:80", "[2001:db8::1]:80", "127.0.0.1:2375", "127.0.0.1:2376"} {
		_, err := net.DialTimeout("tcp", a, 5*time.Second)
		fmt.Println(a, err)
	}
	_, err = net.Dial("unix", "/var/run/mDNSResponder")
	fmt.Println("unix", err)
}
`

func goTool(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("no go tool: %v", err)
	}
	return bin
}

func TestProjectLocalServer(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "main.go"), localServerHelper)
	helper := filepath.Join(root, "helper")
	build := exec.Command(goTool(t), "build", "-o", helper, filepath.Join(root, "main.go"))
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v %s", err, out)
	}
	res := runSpec(t, projectSpec(t, root, helper))
	out := string(res.Stdout)
	if res.ExitCode() != 0 || !strings.HasPrefix(out, "hi\n") || strings.Count(out, "operation not permitted") != 5 {
		t.Fatalf("exit %d, stdout %s, stderr %s", res.ExitCode(), out, res.Stderr)
	}

	spec := projectSpec(t, root, helper)
	spec.LocalServer = false
	if res := runSpec(t, spec); res.ExitCode() == 0 || !strings.Contains(string(res.Stdout), "operation not permitted") {
		t.Fatalf("without LocalServer: exit %d, stdout %s", res.ExitCode(), res.Stdout)
	}
}

func TestProjectReadsCredentials(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	writeTestFile(t, filepath.Join(root, ".env"), "secret")
	writeTestFile(t, filepath.Join(root, "conf/.config/gh/hosts.yml"), "secret")
	writeTestFile(t, filepath.Join(root, "conf/server.pem"), "secret")
	writeTestFile(t, filepath.Join(root, ".env.example"), "sample")
	writeTestFile(t, filepath.Join(home, ".ssh/id_rsa"), "secret")
	for _, script := range []string{
		`cat .env`,
		`cat ` + home + `/.ssh/id_rsa`,
		`mv .env plain; cat plain .env`,
		`ln .env plain; cat plain .env`,
		`cp -c .env plain; cat plain .env`,
		`mv conf/server.pem plain; cat plain conf/server.pem`,
		`mv conf/.config c; cat c/gh/hosts.yml conf/.config/gh/hosts.yml`,
	} {
		res := projectShell(t, root, script)
		if res.ExitCode() == 0 || strings.Contains(string(res.Stdout), "secret") || !strings.Contains(string(res.Stderr), "Operation not permitted") {
			t.Errorf("%q: exit %d, stdout %s, stderr %s", script, res.ExitCode(), res.Stdout, res.Stderr)
		}
	}
	if _, err := os.Stat("/usr/bin/python3"); err == nil {
		const swap = `import ctypes; l = ctypes.CDLL(None); open("decoy", "w").close(); l.renamex_np(b"decoy", b".env", 2); print(open("decoy").read())`
		if res := runSpec(t, projectSpec(t, root, "/usr/bin/python3", "-c", swap)); strings.Contains(string(res.Stdout), "secret") {
			t.Errorf("swapping names exposed .env")
		}
	}
	wantAllowed(t, root, `echo A=1 > .env && echo A=1 > new.pem && mv .env.example .env.sample && rm .env.sample`)
}

func TestProjectProfileDeniesHandoffs(t *testing.T) {
	build := func(local bool) string {
		t.Helper()
		_, profile, err := buildSeatbeltArgs(seatbeltProfileConfig{
			TempDir: "/private/nonexistent/tmp", Homes: []string{"/nonexistent/home"},
			WriteRoots: []string{"/nonexistent/home/p"}, Local: local, LocalServer: local,
		})
		if err != nil {
			t.Fatal(err)
		}
		return profile
	}
	for _, local := range []bool{true, false} {
		profile := build(local)
		for _, rule := range []string{"(deny lsopen)\n", "(deny appleevent-send)\n", "(deny job-creation)\n", "(deny mach-lookup)\n"} {
			if !strings.Contains(profile, rule) {
				t.Errorf("local=%t: missing %q", local, rule)
			}
		}
		_, allowed, _ := strings.Cut(profile, "(deny mach-lookup)\n")
		for _, name := range []string{"lsd", "appleevents", "coreservicesd", "launchservicesd", "nsurlsessiond", "smd", "shortcuts", "pasteboard", "SecurityServer", "securityd", "secd"} {
			if strings.Contains(allowed, "com.apple."+name) || strings.Contains(allowed, "com.apple.coreservices."+name) {
				t.Errorf("local=%t: %s is allowed after the mach-lookup denial", local, name)
			}
		}
		if got := strings.Contains(allowed, "dnssd"); got == local {
			t.Errorf("local=%t: name service lookup allowed = %t", local, got)
		}
	}
	if local := build(true); !strings.Contains(local, "(deny network*)\n") {
		t.Error("local project profile does not deny the network")
	}
	if open := build(false); !strings.Contains(open, "(deny network-outbound (remote unix-socket))\n") {
		t.Error("networked project profile can reach unix sockets")
	}
}

func TestProjectDeniesScheduledJobs(t *testing.T) {
	root := t.TempDir()
	for _, tool := range []string{"/usr/bin/crontab", "/usr/bin/at"} {
		if _, err := os.Stat(tool); err != nil {
			continue
		}
		wantDenied(t, root, tool+" -l")
	}
}

func TestProjectNetworkedDeniesUnixSockets(t *testing.T) {
	root := t.TempDir()
	dir, err := os.MkdirTemp("/tmp", "cvke")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	startUnixPong(t, sock)
	for _, local := range []bool{true, false} {
		spec := projectSpec(t, root, "/usr/bin/nc", "-U", "-w", "2", sock)
		spec.Local = local
		if res := runSpec(t, spec); res.ExitCode() == 0 || len(res.Stdout) != 0 {
			t.Errorf("local=%t: reached a socket outside the sandbox: %s", local, res.Stdout)
		}
	}
}

func TestProjectMachLookups(t *testing.T) {
	helper := machLookupHelper(t)
	root := t.TempDir()
	for _, svc := range []string{"com.apple.nsurlsessiond", "com.apple.xpc.smd", "com.apple.coreservices.launchservicesd", "com.apple.coreservices.appleevents", "com.apple.dnssd.service"} {
		if res := runSpec(t, projectSpec(t, root, helper, svc)); res.ExitCode() == 0 {
			t.Errorf("project sandbox looked up %s", svc)
		}
	}
	if res := runSpec(t, projectSpec(t, root, helper, "com.apple.cfprefsd.daemon")); res.ExitCode() != 0 {
		t.Errorf("lookup of cfprefsd failed: %s %s", res.Stdout, res.Stderr)
	}
}

func TestProjectOrdinaryTools(t *testing.T) {
	root := gitProject(t)
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.test/p\n\ngo 1.21\n")
	writeTestFile(t, filepath.Join(root, "p_test.go"), `package p

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestServer(t *testing.T) {
	if err := os.WriteFile(filepath.Join(t.TempDir(), "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, start := range []func(http.Handler) *httptest.Server{httptest.NewServer, httptest.NewTLSServer} {
		s := start(http.NotFoundHandler())
		r, err := s.Client().Get(s.URL)
		if err != nil || r.StatusCode != 404 {
			t.Fatal(r, err)
		}
		s.Close()
	}
}
`)
	writeTestFile(t, filepath.Join(root, "Makefile"), "out: go.mod\n\tcp go.mod out\n")
	writeTestFile(t, filepath.Join(root, "s.py"), "import subprocess, tempfile\ntempfile.TemporaryFile()\nopen('py', 'w').write(subprocess.check_output(['echo', 'x'], text=True))\n")
	writeTestFile(t, filepath.Join(root, "s.js"), `const h = require("http"), fs = require("fs");
const s = h.createServer((q, r) => r.end("x"));
s.listen(0, "127.0.0.1", () => h.get({host: "localhost", family: 4, port: s.address().port}, r => {
  fs.writeFileSync("js", String(r.statusCode));
  process.exit(0);
}));
`)
	if out, err := exec.Command("/usr/bin/git", "-C", root, "add", "go.mod").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v %s", err, out)
	}
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.test/p\n\ngo 1.22\n")

	cache := t.TempDir()
	run := func(want string, argv ...string) {
		t.Helper()
		spec := projectSpec(t, root, argv...)
		spec.WriteRoots = append(spec.WriteRoots, cache)
		spec.Env = append(spec.Env, "GOCACHE="+cache, "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod")
		res := runSpec(t, spec)
		if res.ExitCode() != 0 || !strings.Contains(string(res.Stdout), want) {
			t.Errorf("%v: exit %d, stdout %s, stderr %s", argv, res.ExitCode(), res.Stdout, res.Stderr)
		}
	}
	optional := func(want, name string, args ...string) {
		t.Helper()
		bin, err := exec.LookPath(name)
		if err != nil {
			t.Logf("%s is not installed", name)
			return
		}
		run(want, append([]string{bin}, args...)...)
	}
	run("ok", goTool(t), "test", "./...")
	run("p_test.go", "/usr/bin/git", "status", "--short")
	run("+go 1.22", "/usr/bin/git", "diff")
	optional("cp go.mod out", "make")
	optional("", "python3", "s.py")
	optional("", "node", "s.js")
}

func TestProjectNetworkedStillConfinesWrites(t *testing.T) {
	root := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "body") }))
	defer server.Close()
	spec := projectSpec(t, root, "/usr/bin/curl", "-sS", "-o", "got", server.URL)
	spec.Local, spec.LocalServer = false, false
	if res := runSpec(t, spec); res.ExitCode() != 0 {
		t.Fatalf("curl: exit %d, %s", res.ExitCode(), res.Stderr)
	}
	wantContent(t, filepath.Join(root, "got"), "body")
	spec.Argv = []string{"/bin/sh", "-c", "echo x > ../escaped"}
	if res := runSpec(t, spec); res.ExitCode() == 0 {
		t.Fatal("a networked project command wrote outside the project")
	}
}

func TestProjectSignals(t *testing.T) {
	root := t.TempDir()
	wantAllowed(t, root, `(sleep 20 & echo $! > pid; wait) & while [ ! -s pid ]; do sleep 0.05; done; kill "$(cat pid)"`)
	outside := exec.Command("/bin/sleep", "60")
	if err := outside.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = outside.Process.Kill(); _ = outside.Wait() }()
	wantDenied(t, root, fmt.Sprintf("kill -0 %d", outside.Process.Pid))
	other, err := Default().Prepare(t.Context(), projectSpec(t, root, "/bin/sleep", "60"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Cleanup()
	if err := other.Cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Cmd.Process.Kill(); _ = other.Cmd.Wait() }()
	time.Sleep(300 * time.Millisecond)
	wantDenied(t, root, fmt.Sprintf("kill -0 %d", other.Cmd.Process.Pid))
}

func TestProjectStandardStreams(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "f")
	writeTestFile(t, outside, "keep")
	res := projectShell(t, root, `echo out > /dev/stdout; echo err > /dev/stderr; echo fd > /dev/fd/1`)
	if res.ExitCode() != 0 || string(res.Stdout) != "out\nfd\n" || string(res.Stderr) != "err\n" {
		t.Errorf("exit %d, stdout %q, stderr %q", res.ExitCode(), res.Stdout, res.Stderr)
	}
	if res := projectShell(t, root, `exec 3< `+outside+`; echo x > /dev/fd/3`); res.ExitCode() == 0 {
		t.Error("reopening a read-only descriptor for writing succeeded")
	}
	wantContent(t, outside, "keep")
}

func TestProjectWriteProtectedHomePaths(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, ".config")
	writeTestFile(t, filepath.Join(root, "gh/hosts.yml"), "keep")
	for script, allowed := range map[string]bool{`echo x > tool.conf`: true, `echo x > gh/hosts.yml`: false, `mv gh g`: false} {
		spec := projectSpec(t, root, "/bin/sh", "-c", script)
		spec.Env = append(spec.Env, "HOME="+home)
		if res := runSpec(t, spec); (res.ExitCode() == 0) != allowed {
			t.Errorf("%q: exit %d, stderr %s", script, res.ExitCode(), res.Stderr)
		}
	}
	wantContent(t, filepath.Join(root, "gh/hosts.yml"), "keep")
}
