// Finds the uncommitted work that a Git command in a project could discard.

package shell

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

const (
	untrackedStatus     = "??"
	gitMovedProblem     = "the command itself changes which repository or settings Git uses"
	noRepositoryProblem = "the folder is not in a Git repository"
	branchMovedProblem  = "an earlier part of the command changes the branch or its commits"
	gitReadProblem      = "Git could not read it"
)

type gitWork struct {
	folder     dirState
	notCounted string
	unclear    bool
}

type gitEntry struct{ status, name string }

type GitState struct {
	Folder     string
	Changed    []string
	Untracked  []string
	NotCounted string
	Problem    string
}

var redirectingVariables = []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR",
	"GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES", "GIT_DISCOVERY_ACROSS_FILESYSTEM", "GIT_EXEC_PATH", "GIT_REPLACE_REF_BASE", "GIT_LITERAL_PATHSPECS",
	"GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS", "HOME", "XDG_CONFIG_HOME"}

func redirectsGit(variable string) bool {
	return slices.Contains(redirectingVariables, variable) || strings.HasPrefix(variable, "GIT_CONFIG")
}

func redirectsPush(variable string) bool {
	return variable == "PATH" || strings.HasPrefix(variable, "GIT_SSH") || variable == "GIT_PROXY_COMMAND" || strings.HasSuffix(strings.ToLower(variable), "_proxy")
}

func (a *analyzer) sets(matches func(string) bool) bool {
	for name := range a.vars {
		if matches(name) {
			return true
		}
	}
	return false
}

func (a *analyzer) gitUnclear(opts []option, folder dirState) bool {
	return !folder.known || a.sets(redirectsGit) || hasOption(opts, "c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--exec-path")
}

var gitConfigOptions = valueOptions("ft", "file", "blob", "type", "default", "comment", "value", "url")

func writesGitConfig(args []string) bool {
	opts, operands := scanPermuted(gitConfigOptions, args)
	switch {
	case hasOption(opts, "e", "--edit", "--add", "--replace-all", "--unset", "--unset-all", "--rename-section", "--remove-section"):
		return true
	case hasOption(opts, "l", "--list", "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color", "--get-colorbool"):
		return false
	}
	return len(operands) != 1 && (len(operands) == 0 || operands[0] != "get" && operands[0] != "list") || len(operands) == 1 && operands[0] == "edit"
}

func (a *analyzer) noteGitWork(args []string) {
	opts, start, _ := scanOptions(gitGlobalOptions, args)
	if a.remoteShell || start == len(args) {
		return
	}
	notCounted, discards := discardsWork(args[start], args[start+1:])
	if !discards {
		return
	}
	folder := a.gitFolder(args)
	a.result.facts.gitWork = append(a.result.facts.gitWork, gitWork{folder: folder, notCounted: notCounted, unclear: a.gitUnclear(opts, folder)})
}

func discardsWork(verb string, args []string) (notCounted string, discards bool) {
	switch verb {
	case "reset", "checkout", "restore", "switch", "rebase":
		return "", true
	case "clean":
		if shortFlag(args, 'x') || shortFlag(args, 'X') {
			return "files that Git ignores", true
		}
		return "", true
	case "stash":
		_, operands := scanPermuted(optGrammar{}, args)
		if len(operands) > 0 && (operands[0] == "drop" || operands[0] == "clear") {
			return "stashed changes", true
		}
	case "push":
		opts, operands := scanPermuted(pushOptions, args)
		if hasOption(opts, "f", "--force", "--force-with-lease", "--mirror") ||
			slices.ContainsFunc(operands, func(s string) bool { return strings.HasPrefix(s, "+") }) {
			return "commits that exist only in the remote repository", true
		}
	}
	return "", false
}

func (engine *Engine) gitStatus(ctx context.Context, folder string) (root string, entries []gitEntry, err error) {
	if scene := engine.Scene; scene != nil {
		entries, err = scene.gitEntries()
		return engine.Options.Dir, entries, err
	}
	folder, err = filepath.EvalSymlinks(folder)
	if err != nil {
		return "", nil, err
	}
	if root = repositoryRoot(folder); root == "" {
		return "", nil, nil
	}
	settings, err := engine.filtersOff(ctx, folder, root, true)
	if err != nil {
		return root, nil, err
	}
	text, code, err := engine.git(ctx, folder, root, true, settings, "status", "--porcelain", "-z", "--no-renames", "--untracked-files=all")
	if err != nil {
		return root, nil, err
	}
	if code != 0 {
		return root, nil, fmt.Errorf("git status exited with status %d", code)
	}
	return root, parseGitStatus(text), nil
}

func parseGitStatus(text string) []gitEntry {
	var entries []gitEntry
	for _, entry := range strings.Split(text, "\x00") {
		if len(entry) > 3 {
			entries = append(entries, gitEntry{entry[:2], entry[3:]})
		}
	}
	return entries
}

type gitStatusResult struct {
	root    string
	entries []gitEntry
	err     error
}

func (x *Execution) gitStatus(ctx context.Context, folder string) (string, []gitEntry, error) {
	found, ok := x.gitStatuses[folder]
	if !ok {
		found.root, found.entries, found.err = x.engine.gitStatus(ctx, folder)
		if x.gitStatuses == nil {
			x.gitStatuses = make(map[string]gitStatusResult)
		}
		x.gitStatuses[folder] = found
	}
	return found.root, found.entries, found.err
}

func (x *Execution) loadGitWork() error {
	ctx, cancel := context.WithTimeout(context.Background(), gitCheckTimeout)
	defer cancel()
	x.gitStates = nil
	for _, work := range x.assessment.facts.gitWork {
		if state := x.gitState(ctx, work); !slices.ContainsFunc(x.gitStates, state.same) {
			x.gitStates = append(x.gitStates, state)
		}
	}
	return x.checkGitPublish(ctx)
}

func (s GitState) same(t GitState) bool {
	return s.Folder == t.Folder && s.NotCounted == t.NotCounted && s.Problem == t.Problem
}

func (x *Execution) gitState(ctx context.Context, work gitWork) GitState {
	state := GitState{Folder: x.engine.Options.Dir, NotCounted: work.notCounted}
	if work.unclear || x.assessment.facts.movesGit {
		state.Problem = gitMovedProblem
		return state
	}
	root, entries, err := x.gitStatus(ctx, work.folder.dir)
	switch {
	case err != nil:
		state.Folder, state.Problem = work.folder.dir, gitReadProblem
		return state
	case root == "":
		state.Folder, state.Problem = work.folder.dir, noRepositoryProblem
		return state
	}
	state.Folder = x.repositoryFolder(root)
	for _, e := range entries {
		path := x.projectPath(filepath.Join(root, filepath.FromSlash(e.name)))
		if e.status == untrackedStatus {
			state.Untracked = append(state.Untracked, path)
		} else {
			state.Changed = append(state.Changed, path)
		}
	}
	return state
}

func (x *Execution) repositoryFolder(root string) string {
	dir := x.engine.Options.Dir
	if real, ok := realPath(dir); ok && root != "" && !under(filepath.ToSlash(real), filepath.ToSlash(root)) {
		return root
	}
	return dir
}

func (x *Execution) projectPath(path string) string {
	dir := x.engine.Options.Dir
	if real, ok := realPath(dir); ok && under(filepath.ToSlash(path), filepath.ToSlash(real)) {
		return dir + strings.TrimPrefix(path, real)
	}
	return path
}

func (x *Execution) GitStates() []GitState { return slices.Clone(x.gitStates) }

func (x *Execution) boundGitWork() []string {
	var out []string
	for _, s := range x.gitStates {
		hash := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %q", s.Folder, s.Changed, s.Untracked, s.Problem))
		out = append(out, hex.EncodeToString(hash[:]))
	}
	return out
}
