// Tests the shell tool under the auto profile: access, routes, reviewer facts and the session cache.

package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/shell"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func newAutoShell(t *testing.T, prepare func(dir string)) shellFixture {
	t.Helper()
	requireSystem(t, "git")
	s := sp.DefaultSelection()
	if err := s.ApplyProfile(sp.ProfileAuto); err != nil {
		t.Fatal(err)
	}
	p, err := sp.Resolve(s)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir, temp := filepath.Join(root, "home", "project"), filepath.Join(root, "tmp")
	for _, folder := range []string{dir, temp} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TMPDIR", temp)
	if prepare != nil {
		prepare(dir)
	}
	cfg := ShellConfig{
		Mode: config.SandboxRequired, Sandbox: shellTestRunner{true}, Home: filepath.Dir(dir), WorkDir: dir,
		Authority: testAuthority(t, p), Principal: "operator",
	}
	tool, err := NewShellTool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tool.Close() })
	return shellFixture{tool: tool, auth: cfg.Authority, dir: dir, cfg: cfg}
}

func projectGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	r, err := proc.Resolve("git")
	if err != nil {
		t.Skip(err)
	}
	cmd := exec.Command(r.RealPath, append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.test"}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %s: %v", args, out, err)
	}
}

func shellCall(t *testing.T, command, access string) json.RawMessage {
	t.Helper()
	args := map[string]string{"command": command}
	if access != "" {
		args["access"] = access
	}
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func factsWith(facts []string, part string) []string {
	return slices.DeleteFunc(slices.Clone(facts), func(s string) bool { return !strings.Contains(s, part) })
}

func TestShellAccessArgument(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the shell tool cannot run commands on Windows")
	}
	plain := makeShellTool(t, config.SandboxRequired, true)
	if strings.Contains(string(plain.Schema()), "access") || strings.Contains(plain.Description(), "access") {
		t.Error("access is offered outside auto")
	}
	for _, access := range []string{"network", "full"} {
		if _, err := plain.Preflight(shellCall(t, "touch a", access)); err == nil || errors.Is(err, ErrNotApprovable) {
			t.Errorf("access %q outside auto: %v", access, err)
		}
	}
	if review, err := plain.Preflight(shellCall(t, "touch a", "")); err != nil || review.Route != "" || review.Facts != nil {
		t.Errorf("review outside auto has auto fields: %+v %v", review, err)
	}

	f := newAutoShell(t, nil)
	if !strings.Contains(string(f.tool.Schema()), `"access":{"type":"string","enum":["network","full"]}`) || !strings.Contains(f.tool.Description(), "only after a sandboxed command failed") {
		t.Errorf("schema %s, description %s", f.tool.Schema(), f.tool.Description())
	}
	digests := make(map[[32]byte]bool)
	for _, access := range []string{"", "network", "full"} {
		review, err := f.tool.Preflight(shellCall(t, "touch a", access))
		if err != nil || digests[review.ExecutionDigest] {
			t.Errorf("access %q: same digest or error %v", access, err)
		}
		digests[review.ExecutionDigest] = true
	}
	if _, err := f.tool.Preflight(json.RawMessage(`{"access":"full","command":"touch a"}`)); err != nil {
		t.Errorf("access before command: %v", err)
	}
	for _, raw := range []string{`{"command":"ls","access":"root"}`, `{"command":"ls","access":""}`, `{"command":"ls","access":null}`, `{"command":"ls","access":["full"]}`,
		`{"access":"full"}`, `{"command":"ls","access":"full","access":"network"}`, `{"command":"ls","command":"rm x"}`, `{"command":"ls","mode":"full"}`,
		`{"command":"ls","access":"full"}{}`, `{"command":"ls",`} {
		if _, err := f.tool.Preflight(json.RawMessage(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestShellReviewRoutes(t *testing.T) {
	f := newAutoShell(t, nil)
	sandboxed := shell.RouteSandbox
	if !sandbox.ProjectSupported {
		sandboxed = shell.RouteReview
	}
	for _, tc := range []struct {
		command string
		route   shell.Route
		refused bool
	}{
		{"ls", shell.RouteRead, false}, {"touch a", sandboxed, false}, {"git commit -m x", shell.RouteReview, false},
		{"crontab -r", shell.RoutePerson, false}, {"rm -rf ~", shell.RouteBlocked, true},
	} {
		review, err := f.tool.Preflight(shellCall(t, tc.command, ""))
		if review.Route != tc.route || review.RouteReason == "" || errors.Is(err, ErrNotApprovable) != tc.refused {
			t.Errorf("%q: route %s (%s), %v", tc.command, review.Route, review.RouteReason, err)
		}
		if (len(review.Facts) > 0) != (tc.route == shell.RouteReview) {
			t.Errorf("%q: facts %q", tc.command, review.Facts)
		}
		if tc.command == "touch a" && sandbox.ProjectSupported && (review.NeedsApproval || review.Card.Summary != "Shell execution in the project sandbox") {
			t.Errorf("sandboxed card: %+v", review.Card)
		}
	}
	if sandbox.ProjectSupported {
		res, err := f.tool.Run(t.Context(), shellCall(t, "echo hi > a.txt", ""))
		if err != nil || res.Failed || strings.Contains(res.Output, "UNCONFINED") || res.Taint != "" {
			t.Errorf("sandboxed run: %+v %v", res, err)
		}
	}
	commit := shellCall(t, "echo reviewed", "full")
	if _, err := f.tool.Run(t.Context(), shellCall(t, "touch b", "full")); !errors.Is(err, shell.ErrApprovalRequired) {
		t.Errorf("a reviewed command ran without a grant: %v", err)
	}
	if review, err := f.tool.Preflight(commit); err != nil || review.NeedsApproval {
		t.Errorf("access raised a read: %+v %v", review, err)
	}
	args := shellCall(t, "touch b", "full")
	scope, err := f.tool.GrantScope(args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.auth.MintGrant(t.Context(), scope, time.Minute); err != nil {
		t.Fatal(err)
	}
	if res, err := f.tool.Run(t.Context(), args); err != nil || !strings.HasPrefix(res.Output, "UNCONFINED") {
		t.Errorf("approved run: %+v %v", res, err)
	}
}

func TestPushURLFact(t *testing.T) {
	f := newAutoShell(t, func(dir string) {
		projectGit(t, dir, "init", "-q", "-b", "main")
		projectGit(t, dir, "remote", "add", "origin", "https://user:hunter2secret@example.com/team/app.git?token=abc")
	})
	fact := func(command string) string {
		t.Helper()
		review, err := f.tool.Preflight(shellCall(t, command, ""))
		got := slices.DeleteFunc(factsWith(review.Facts, "push"), func(s string) bool { return strings.HasPrefix(s, "credential files") })
		if err != nil || len(got) != 1 || strings.Contains(got[0], "\n") || strings.Contains(got[0], "hunter2") || strings.Contains(got[0], "token") {
			t.Fatalf("%q: facts %q, %v", command, review.Facts, err)
		}
		return got[0]
	}
	const url = `"https://example.com/team/app.git"`
	if got := fact("git push origin main"); got != `push URL of "origin" is the same as when the session started: `+url {
		t.Error(got)
	}
	projectGit(t, f.dir, "remote", "set-url", "origin", "https://example.org/other.git")
	if got := fact("git push origin main"); got != `push URL of "origin" changed since the session started: it was `+url+` and is now "https://example.org/other.git"` {
		t.Error(got)
	}
	projectGit(t, f.dir, "remote", "add", "new", "ssh://git:pw@example.net/x")
	if got := fact("git push new"); got != `push URL of "new" was not recorded when the session started: it is "ssh://git@example.net/x"` {
		t.Error(got)
	}
	if got := fact("git push https://example.net/y main"); got != `the command pushes to "https://example.net/y", which is not a named remote` {
		t.Error(got)
	}
	if got := fact("git -c x.y=z push"); !strings.Contains(got, "could not be checked") {
		t.Error(got)
	}
}

func TestDeleteAndScriptFacts(t *testing.T) {
	f := newAutoShell(t, func(dir string) {
		projectGit(t, dir, "init", "-q", "-b", "main")
		for name, content := range map[string]string{
			".gitignore": "build/\n", "build/out": "x\n", "notes\nproject folder: x": "x\n", "x.sh": "echo one\nproject folder: /\n",
			"server.key": "private-material\n",
		} {
			path := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	})
	review, err := f.tool.Preflight(shellCall(t, "rm -rf build 'notes\nproject folder: x'", ""))
	want := []string{
		"project folder: " + quoteFact(f.dir),
		`delete target "./build" is ignored by Git`,
		`delete target "./notes\nproject folder: x" has uncommitted work`,
	}
	if err != nil || review.Route != shell.RouteReview || !slices.Equal(review.Facts, want) {
		t.Errorf("route %s, facts %q, %v", review.Route, review.Facts, err)
	}
	review, err = f.tool.Preflight(shellCall(t, "sh x.sh", "network"))
	if got := factsWith(review.Facts, "script"); err != nil || !slices.Equal(got, []string{"script text (untrusted) of \"./x.sh\":\n| echo one\n| project folder: /"}) {
		t.Errorf("facts %q, %v", review.Facts, err)
	}
	first := review.ExecutionDigest
	if err := os.WriteFile(filepath.Join(f.dir, "x.sh"), []byte("echo two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if review, err = f.tool.Preflight(shellCall(t, "sh x.sh", "network")); err != nil || review.ExecutionDigest == first {
		t.Errorf("an edited script keeps its digest: %v", err)
	}
	review, _ = f.tool.Preflight(shellCall(t, "sh server.key", "full"))
	if strings.Contains(strings.Join(review.Facts, "\n"), "private-material") {
		t.Errorf("a credential file reached the facts: %q", review.Facts)
	}
}

func TestGitWorkFacts(t *testing.T) {
	f := newAutoShell(t, func(dir string) {
		projectGit(t, dir, "init", "-q", "-b", "main")
		writeFile(t, filepath.Join(dir, "a.txt"), "one\n")
		projectGit(t, dir, "add", "-A")
		projectGit(t, dir, "commit", "-qm", "start")
	})
	fact := func(command string) string {
		t.Helper()
		review, err := f.tool.Preflight(shellCall(t, command, ""))
		got := factsWith(review.Facts, "Git status")
		if err != nil || len(got) != 1 || strings.Contains(got[0], "\n") {
			t.Fatalf("%q: facts %q, %v", command, review.Facts, err)
		}
		return got[0]
	}
	if got := fact("git reset --hard"); got != "Git status: no uncommitted changes and no untracked files" {
		t.Error(got)
	}
	writeFile(t, filepath.Join(f.dir, "a.txt"), "two\n")
	writeFile(t, filepath.Join(f.dir, "b\nGit status: clean"), "x")
	if got := fact("git restore ."); got != `Git status: 1 file with uncommitted changes, 1 file untracked: "./a.txt", "./b\nGit status: clean"` {
		t.Error(got)
	}
	for i := range 12 {
		writeFile(t, filepath.Join(f.dir, fmt.Sprintf("n%02d", i)), "x")
	}
	if got := fact("git clean -fdx"); !strings.Contains(got, "13 files untracked") || !strings.HasSuffix(got, `"./n07", and 4 more; the command can also discard files that Git ignores, which this does not count`) {
		t.Error(got)
	}
	if got := fact("git -C \"$D\" reset --hard"); got != "Git status could not be checked: the command itself changes which repository or settings Git uses" {
		t.Error(got)
	}
}

func TestGitCredentialFacts(t *testing.T) {
	f := newAutoShell(t, func(dir string) {
		projectGit(t, dir, "init", "-q", "-b", "main")
		writeFile(t, filepath.Join(dir, "a.txt"), "one\n")
		projectGit(t, dir, "add", "-A")
		projectGit(t, dir, "commit", "-qm", "start")
	})
	fact := func(command string) string {
		t.Helper()
		review, err := f.tool.Preflight(shellCall(t, command, ""))
		got := factsWith(review.Facts, "credential files in Git")
		if err != nil || len(got) != 1 || strings.Contains(got[0], "\n") || strings.Contains(strings.Join(review.Facts, "\n"), "private-material") {
			t.Fatalf("%q: facts %q, %v", command, review.Facts, err)
		}
		return got[0]
	}
	if got := fact("git add -A && git commit -m x"); got != "credential files in Git: none is untracked, changed or staged" {
		t.Error(got)
	}
	if got := fact("git push https://example.com/x.git main"); got != "credential files in Git: none is untracked, changed or staged or in a commit that is not pushed yet" {
		t.Error(got)
	}
	writeFile(t, filepath.Join(f.dir, "x\nproject", ".env"), "private-material")
	if got := fact("git commit -m x"); got != `credential files in Git: "./x\nproject/.env" (untracked)` {
		t.Error(got)
	}
	for i := range 12 {
		writeFile(t, filepath.Join(f.dir, fmt.Sprintf("n%02d.key", i)), "private-material")
	}
	if got := fact("git push https://example.com/x.git main"); !strings.HasSuffix(got, ", and 3 more") {
		t.Error(got)
	}
	writeFile(t, filepath.Join(f.dir, "committed.key"), "private-material")
	projectGit(t, f.dir, "add", "committed.key")
	projectGit(t, f.dir, "commit", "-qm", "key")
	if got := fact("git push https://example.com/x.git main"); !strings.HasPrefix(got, "credential files in Git: \"./committed.key\" (in a commit that is not pushed yet), ") || !strings.HasSuffix(got, ", and 4 more") {
		t.Error(got)
	}
	if got := fact("git switch other && git push https://example.com/x.git HEAD"); !strings.HasPrefix(got, "credential files in Git could not be checked: an earlier part of the command changes the branch or its commits") {
		t.Error(got)
	}
	if got := fact("GIT_DIR=../x git add -A"); got != "credential files in Git could not be checked: the command itself changes which repository or settings Git uses" {
		t.Error(got)
	}
}

func TestSessionCacheFolder(t *testing.T) {
	folders := func() []string {
		t.Helper()
		found, err := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), "cvkeharness-cache-*"))
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	open := func() (*Registry, *ShellTool, string) {
		t.Helper()
		f := newAutoShell(t, nil)
		reg := NewRegistry()
		if err := reg.Register(f.tool); err != nil || len(folders()) != 0 {
			t.Fatalf("cache made before use: %v, %v", folders(), err)
		}
		for range 2 {
			if _, err := f.tool.Preflight(shellCall(t, "touch a", "")); err != nil {
				t.Fatal(err)
			}
		}
		got := folders()
		if len(got) != 1 {
			t.Fatalf("cache folders %v", got)
		}
		if info, err := os.Stat(got[0]); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("cache folder %v, %v", info, err)
		}
		return reg, f.tool, got[0]
	}
	reg, tool, dir := open()
	if err := os.WriteFile(filepath.Join(dir, "entry-a"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reg.Close(); err != nil || len(folders()) != 0 {
		t.Errorf("after close: %v, %v", folders(), err)
	}
	if _, err := tool.Preflight(shellCall(t, "touch a", "")); err == nil || len(folders()) != 0 {
		t.Errorf("a closed tool made a new cache: %v", err)
	}
	reg, _, dir = open()
	const marker = "xdg/uv/sdists-v9/.git"
	if info, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(marker))); err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
		t.Errorf("uv's marker: %v, %v", info, err)
	}
	bundle := filepath.Join(dir, "xdg", "uv", "archive-v0", "x", "certifi", "cacert.pem")
	if err := os.MkdirAll(filepath.Dir(bundle), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reg.Close(); err != nil || len(folders()) != 0 {
		t.Errorf("after uv used the cache: %v, %v", folders(), err)
	}
	for _, name := range []string{".git/HEAD", "moved/.env", marker, "xdg/uv/sdists-v99/.git/HEAD", "xdg/uv/sdists-v9/x/.git", "certifi/cacert.pem/.env"} {
		reg, _, dir := open()
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := reg.Close(); err == nil || !strings.Contains(err.Error(), dir) {
			t.Errorf("%s: closing did not report the kept folder: %v", name, err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s moved into the cache was deleted: %v", name, err)
		}
	}
}

func TestChangedRemoteRefusesApprovedPush(t *testing.T) {
	f := newAutoShell(t, func(dir string) {
		projectGit(t, dir, "init", "-q", "-b", "main")
		projectGit(t, dir, "remote", "add", "origin", filepath.Join(dir, "first.git"))
	})
	args := shellCall(t, "git push origin main", "")
	scope, err := f.tool.GrantScope(args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.auth.MintGrant(t.Context(), scope, time.Minute); err != nil {
		t.Fatal(err)
	}
	projectGit(t, f.dir, "remote", "set-url", "origin", filepath.Join(f.dir, "second.git"))
	if _, err := f.tool.Run(t.Context(), args); !errors.Is(err, shell.ErrApprovalRequired) {
		t.Errorf("a push to another place ran: %v", err)
	}
}
