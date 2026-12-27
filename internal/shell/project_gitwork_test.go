// Tests what a Git command in a project is said to discard, and that an approval depends on it.

package shell

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func gitStatesOf(t *testing.T, e *Engine, command string) []GitState {
	t.Helper()
	x, err := e.Preflight(command)
	if route, reason := x.Route(); err != nil || route != RouteReview {
		t.Fatalf("%q: route %s (%s), %v", command, route, reason, err)
	}
	return x.GitStates()
}

func TestGitWorkCommands(t *testing.T) {
	e, _ := autoEngine(t)
	dir := e.Options.Dir
	testRepository(t, dir)
	writeProjectFile(t, filepath.Join(dir, "clean.txt"), "edited\n")
	writeProjectFile(t, filepath.Join(dir, "notes", "a.md"), "x\n")
	writeProjectFile(t, filepath.Join(dir, "build", "out"), "x\n")
	want := GitState{Folder: dir, Changed: []string{filepath.Join(dir, "clean.txt")}, Untracked: []string{filepath.Join(dir, "notes", "a.md")}}
	for command, notCounted := range map[string]string{
		"git reset --hard": "", "git checkout -- clean.txt": "", "git restore .": "", "git switch main": "", "git rebase main": "",
		"git clean -fd": "", "git clean -fdx": "files that Git ignores", "git stash drop": "stashed changes", "git stash clear": "stashed changes",
		"git push --force": "commits that exist only in the remote repository", "git push -f origin main": "commits that exist only in the remote repository",
		"git push origin +main": "commits that exist only in the remote repository", "cd src && git reset --hard": "", "git -C src reset --hard": "",
		"export CI=true && git reset --hard": "", "GIT_AUTHOR_NAME=x git rebase main": "", "GIT_EDITOR=true git rebase main": "",
		"GIT_OPTIONAL_LOCKS=0 git status && git reset --hard": "", "export GIT_TRACE=1; git reset --hard": "", "env GIT_PAGER=cat git reset --hard": "",
		"git config --get user.name; git reset --hard": "", "git config user.name; git reset --hard": "", "git config list && git reset --hard": "", "npm test; git checkout .": "",
		"sh -c 'git reset --hard'": "",
	} {
		got := gitStatesOf(t, e, command)
		if len(got) != 1 || got[0].Folder != want.Folder || got[0].Problem != "" || got[0].NotCounted != notCounted ||
			!slices.Equal(got[0].Changed, want.Changed) || !slices.Equal(got[0].Untracked, want.Untracked) {
			t.Errorf("%q: %+v", command, got)
		}
	}
	for _, command := range []string{"git commit -m x", "git push origin main", "git fetch", "git stash", "git stash pop", "git merge main"} {
		if got := gitStatesOf(t, e, command); len(got) != 0 {
			t.Errorf("%q: %+v", command, got)
		}
	}
	for _, command := range []string{"GIT_DIR=../x git reset --hard", "export GIT_WORK_TREE=/x; git reset --hard", "git --git-dir=/x reset --hard",
		"git -c core.worktree=/x reset --hard", "git -C \"$D\" reset --hard", "git -C .. reset --hard",
		"GIT_INDEX_FILE=x git reset --hard", "GIT_OBJECT_DIRECTORY=x git reset --hard", "GIT_COMMON_DIR=x git reset --hard", "GIT_NAMESPACE=x git reset --hard",
		"GIT_CONFIG_GLOBAL=x git reset --hard", "GIT_CONFIG_COUNT=1 git reset --hard", "HOME=/x git reset --hard", "XDG_CONFIG_HOME=x git reset --hard",
		"env GIT_DIR=x git reset --hard", "git -c user.name=x reset --hard", "git config core.worktree /x && git reset --hard",
		"git config set core.worktree /x && git reset --hard", "git config --unset core.excludesFile; git reset --hard"} {
		if got := gitStatesOf(t, e, command); len(got) != 1 || got[0].Problem == "" {
			t.Errorf("%q: %+v", command, got)
		}
	}
}

func TestGitWorkElsewhere(t *testing.T) {
	e, _ := autoEngine(t)
	other := filepath.Join(e.Options.Home, "other")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	testRepository(t, other)
	writeProjectFile(t, filepath.Join(other, "new"), "x")
	got := gitStatesOf(t, e, "git -C ../other reset --hard")
	if len(got) != 1 || got[0].Folder != other || !slices.Equal(got[0].Untracked, []string{filepath.Join(other, "new")}) || len(got[0].Changed) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestGitWorkIsBound(t *testing.T) {
	e, _ := autoEngine(t)
	dir := e.Options.Dir
	testRepository(t, dir)
	digest := func(command string) [32]byte {
		t.Helper()
		x, err := e.Preflight(command)
		if err != nil {
			t.Fatal(err)
		}
		return x.Digest()
	}
	const discard, fetch = "git reset --hard", "git fetch"
	before, unrelated := digest(discard), digest(fetch)
	if digest(discard) != before {
		t.Fatal("the digest is not stable")
	}
	writeProjectFile(t, filepath.Join(dir, "src", "main.go"), "package edited\n")
	if digest(discard) == before {
		t.Error("new uncommitted work keeps the approval")
	}
	if digest(fetch) != unrelated {
		t.Error("the state of the project is bound to a command that discards nothing")
	}
}

func TestHarmlessGitSettingKeepsTheBinding(t *testing.T) {
	for _, command := range []string{"GIT_OPTIONAL_LOCKS=0 git status && git reset --hard", "GIT_EDITOR=true git rebase main"} {
		e, _ := autoEngine(t)
		testRepository(t, e.Options.Dir)
		before, err := e.Preflight(command)
		if err != nil {
			t.Fatal(err)
		}
		writeProjectFile(t, filepath.Join(e.Options.Dir, "src", "main.go"), "package edited\n")
		if after, err := e.Preflight(command); err != nil || after.Digest() == before.Digest() {
			t.Errorf("%q keeps its digest after a file changed, %v", command, err)
		}
	}
}
