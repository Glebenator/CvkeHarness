// Tests which credential files a git add, commit or push is said to publish, and when a person decides.

package shell

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func credentialRepository(t *testing.T) (*Engine, string) {
	t.Helper()
	e, _ := autoEngine(t)
	dir := e.Options.Dir
	testRepository(t, dir)
	remote := filepath.Join(filepath.Dir(e.Options.Home), "remote.git")
	testGit(t, dir, "init", "-q", "--bare", remote)
	testGit(t, dir, "remote", "add", "origin", remote)
	testGit(t, dir, "push", "-q", "-u", "origin", "main")
	return e, dir
}

func credentialsOf(t *testing.T, e *Engine, command string) (Route, []string) {
	t.Helper()
	x, err := e.Preflight(command)
	if err != nil {
		t.Fatalf("%q: %v", command, err)
	}
	var out []string
	for _, c := range x.CredentialFiles() {
		if c.Problem != "" {
			out = append(out, "problem")
		}
		for _, f := range c.Files {
			out = append(out, strings.TrimPrefix(f.Path, e.Options.Dir+"/")+" "+string(f.State))
		}
	}
	route, _ := x.Route()
	return route, out
}

func TestGitCredentialStaging(t *testing.T) {
	e, dir := credentialRepository(t)
	for _, command := range []string{"git add -A", "git commit -am x", "git push", "git add -A && git commit -m x && git push"} {
		if route, got := credentialsOf(t, e, command); route != RouteReview || len(got) != 0 {
			t.Errorf("clean, %q: %s %q", command, route, got)
		}
	}
	x, err := e.Preflight("git add -A && git commit -m x && git push")
	if err != nil || len(x.CredentialFiles()) != 1 || !x.CredentialFiles()[0].Pushes {
		t.Errorf("one checked folder expected: %+v, %v", x.CredentialFiles(), err)
	}
	writeProjectFile(t, filepath.Join(dir, "api", ".env"), "x\n")
	writeProjectFile(t, filepath.Join(dir, "certs", "cacert.pem"), "x\n")
	writeProjectFile(t, filepath.Join(dir, "build", "ignored.key"), "x\n")
	untracked := []string{"api/.env untracked"}
	for command, want := range map[string]Route{
		"git add -A": RoutePerson, "git add .": RoutePerson, "git add --all": RoutePerson, "git add --al": RoutePerson, "git add api": RoutePerson,
		"git add '*'": RoutePerson, "git add :/": RoutePerson, "cd api && git add .": RoutePerson, "git -C api add .": RoutePerson,
		"git add \"$F\"": RoutePerson, "git stage -A": RoutePerson, "sh -c 'git add -A'": RoutePerson, "git add --pathspec-from-file=list": RoutePerson,
		"git add -A && git commit -m x && git push": RoutePerson,
		"git add src": RouteReview, "git add src/main.go": RouteReview, "git add -u": RouteReview, "git add ':!api' .": RouteReview,
		"git commit -am x": RouteReview, "git commit -m x": RouteReview, "git push": RouteReview, "git add src && git commit -m x && git push": RouteReview,
	} {
		if route, got := credentialsOf(t, e, command); route != want || !slices.Equal(got, untracked) {
			t.Errorf("untracked, %q: %s %q, want %s", command, route, got, want)
		}
	}
	if route, _ := credentialsOf(t, e, "git add -f build"); route != RoutePerson {
		t.Errorf("a forced ignored file: %s", route)
	}
	if route, _ := credentialsOf(t, e, "git add build"); route != RouteReview {
		t.Errorf("an ignored file: %s", route)
	}
	testGit(t, dir, "add", "api/.env")
	for _, command := range []string{"git commit -m x", "git commit -am x", "git add -A", "git push"} {
		if route, got := credentialsOf(t, e, command); route != RouteReview || !slices.Equal(got, []string{"api/.env staged"}) {
			t.Errorf("staged, %q: %s %q", command, route, got)
		}
	}
	testGit(t, dir, "commit", "-qm", "env")
	if route, got := credentialsOf(t, e, "git commit -m y"); route != RouteReview || len(got) != 0 {
		t.Errorf("committed: %s %q", route, got)
	}
	for _, command := range []string{"git push", "git push origin main", "git push origin HEAD:x", "git push --all", "git push --mirror", "git push origin HEAD --tags", "git push -u origin main"} {
		if route, got := credentialsOf(t, e, command); route != RouteReview || !slices.Equal(got, []string{"api/.env in a commit that is not pushed yet"}) {
			t.Errorf("unpushed, %q: %s %q", command, route, got)
		}
	}
	testGit(t, dir, "push", "-q")
	if _, got := credentialsOf(t, e, "git push"); len(got) != 0 {
		t.Errorf("pushed: %q", got)
	}
	writeProjectFile(t, filepath.Join(dir, "api", ".env"), "y\n")
	for command, want := range map[string]Route{
		"git commit -am x": RoutePerson, "git commit --all -m x": RoutePerson, "git commit -m x api": RoutePerson, "git add -u": RoutePerson, "git add -A": RoutePerson,
		"git commit -m x": RouteReview, "git commit -m x src": RouteReview,
	} {
		if route, got := credentialsOf(t, e, command); route != want || !slices.Equal(got, []string{"api/.env changed, not staged"}) {
			t.Errorf("changed, %q: %s %q, want %s", command, route, got, want)
		}
	}
	if err := os.Remove(filepath.Join(dir, "api", ".env")); err != nil {
		t.Fatal(err)
	}
	if route, got := credentialsOf(t, e, "git add -A"); route != RouteReview || len(got) != 0 {
		t.Errorf("deleted: %s %q", route, got)
	}
}

func TestGitCredentialHistory(t *testing.T) {
	e, dir := credentialRepository(t)
	writeProjectFile(t, filepath.Join(dir, "server.key"), "x\n")
	testGit(t, dir, "add", "-A")
	testGit(t, dir, "commit", "-qm", "key")
	testGit(t, dir, "rm", "-q", "server.key")
	testGit(t, dir, "commit", "-qm", "remove")
	if _, got := credentialsOf(t, e, "git push"); !slices.Equal(got, []string{"server.key in a commit that is not pushed yet"}) {
		t.Errorf("a key in an earlier commit: %q", got)
	}
	for _, command := range []string{"git push origin \"$B\"", "git -C \"$D\" push", "GIT_DIR=../x git add -A"} {
		if _, got := credentialsOf(t, e, command); !slices.Equal(got, []string{"problem"}) {
			t.Errorf("%q: %q", command, got)
		}
	}
}

func TestGitCredentialsAreBound(t *testing.T) {
	e, dir := credentialRepository(t)
	digest := func() [32]byte {
		t.Helper()
		x, err := e.Preflight("git push")
		if err != nil {
			t.Fatal(err)
		}
		return x.Digest()
	}
	before := digest()
	writeProjectFile(t, filepath.Join(dir, "notes.txt"), "x\n")
	if digest() != before {
		t.Error("an unrelated file changes the approval")
	}
	writeProjectFile(t, filepath.Join(dir, ".env"), "x\n")
	if digest() == before {
		t.Error("a new credential file keeps the approval")
	}
}

func TestGitCredentialsWithHarmlessSettings(t *testing.T) {
	e, dir := credentialRepository(t)
	writeProjectFile(t, filepath.Join(dir, ".env"), "x\n")
	for _, command := range []string{"git add -A && git commit -m x && GIT_TRACE=1 git push", "GIT_TERMINAL_PROMPT=0 git add -A"} {
		if route, got := credentialsOf(t, e, command); route != RoutePerson || !slices.Equal(got, []string{".env untracked"}) {
			t.Errorf("%q: %s %q", command, route, got)
		}
	}
	testGit(t, dir, "add", "-A")
	testGit(t, dir, "commit", "-qm", "env")
	unpushed := []string{".env in a commit that is not pushed yet"}
	for _, command := range []string{"GIT_TERMINAL_PROMPT=0 git push", "GIT_TRACE=1 git push origin main", "export GIT_TRACE=1; git push", "CI=true git push",
		"GIT_SSH_COMMAND='ssh -v' git push"} {
		if route, got := credentialsOf(t, e, command); route != RouteReview || !slices.Equal(got, unpushed) {
			t.Errorf("%q: %s %q", command, route, got)
		}
	}
	for command, known := range map[string]bool{
		"GIT_TERMINAL_PROMPT=0 git push": true, "CI=true git push": true, "GIT_SSH_COMMAND='ssh -v' git push": false, "https_proxy=http://x git push": false,
		"GIT_CONFIG_GLOBAL=x git push": false, "PATH=/x:$PATH git push": false,
	} {
		x, err := e.Preflight(command)
		if err != nil {
			t.Fatal(err)
		}
		if got := x.PushTargets(PushURLs{}); len(got) != 1 || (got[0].Problem == "") != known {
			t.Errorf("%q: push target %+v", command, got)
		}
	}
	for _, command := range []string{"git config remote.origin.url x && git push", "git -c push.default=matching push", "GIT_DIR=x git push", "GIT_INDEX_FILE=x git commit -m x"} {
		if _, got := credentialsOf(t, e, command); !slices.Equal(got, []string{"problem"}) {
			t.Errorf("%q: %q", command, got)
		}
	}
}

func TestGitCredentialsOutsideARepository(t *testing.T) {
	e, _ := autoEngine(t)
	for _, command := range []string{"git add -A", "git init && git add -A && git commit -m x"} {
		if _, got := credentialsOf(t, e, command); !slices.Equal(got, []string{"problem"}) {
			t.Errorf("%q: %q", command, got)
		}
	}
}

func TestGitCredentialsOfAnotherBranch(t *testing.T) {
	e, dir := credentialRepository(t)
	testGit(t, dir, "checkout", "-q", "-b", "release")
	writeProjectFile(t, filepath.Join(dir, ".env"), "x\n")
	testGit(t, dir, "add", "-A")
	testGit(t, dir, "commit", "-qm", "env")
	testGit(t, dir, "checkout", "-q", "main")
	for _, command := range []string{"git switch release && git push origin HEAD", "git checkout release; git push", "git merge release && git push",
		"git pull && git push", "git rebase release && git push", "git cherry-pick release && git push", "git reset --hard release && git push -f",
		"git commit --amend --no-edit && git push", "git branch -f main release && git push origin main", "git update-ref refs/heads/main release && git push",
		"git fetch . release:main && git push origin main", "sh -c 'git switch release' && git push", "gh pr checkout 4 && git push", "git unknown-alias && git push",
		"for b in a c; do git push origin HEAD; git switch release; done", "p() { git push; }; git switch release; p"} {
		x, err := e.Preflight(command)
		if err != nil {
			t.Fatalf("%q: %v", command, err)
		}
		if found := x.CredentialFiles(); !slices.ContainsFunc(found, func(c CredentialFiles) bool { return c.Pushes && c.Problem == branchMovedProblem }) {
			t.Errorf("%q: %+v", command, found)
		}
	}
	for _, command := range []string{"git add src && git commit -m x && git push", "git fetch && git push", "git push && git switch release", "git status; git log; git push",
		"git tag v1 && git push origin v1", "git branch --list && git push", "npm test && git push", "export CI=1; git push; git switch release"} {
		if _, got := credentialsOf(t, e, command); len(got) != 0 {
			t.Errorf("%q: %q", command, got)
		}
	}
}

func TestGitCredentialOrder(t *testing.T) {
	e, dir := credentialRepository(t)
	writeProjectFile(t, filepath.Join(dir, "z", ".env"), "x\n")
	testGit(t, dir, "add", "-A")
	testGit(t, dir, "commit", "-qm", "env")
	writeProjectFile(t, filepath.Join(dir, "y.key"), "x\n")
	testGit(t, dir, "add", "-A")
	for i := range 12 {
		writeProjectFile(t, filepath.Join(dir, "a"+string(rune('a'+i))+".key"), "x\n")
	}
	for _, command := range []string{"git push", "git commit -m x && git push"} {
		_, got := credentialsOf(t, e, command)
		if len(got) != 14 || got[0] != "z/.env in a commit that is not pushed yet" || got[1] != "y.key staged" {
			t.Errorf("%q: %q", command, got)
		}
	}
	writeProjectFile(t, filepath.Join(dir, "x.key"), "x\n")
	if route, got := credentialsOf(t, e, "git add x.key && git push"); route != RoutePerson || got[0] != "z/.env in a commit that is not pushed yet" || got[1] != "x.key untracked" || got[2] != "y.key staged" {
		t.Errorf("a file the command adds: %s %q", route, got)
	}
}
