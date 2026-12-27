// Finds credential files that a git add, commit or push in a project could publish.

package shell

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	stagesCredential     = "Git would add a credential file"
	maxCredentialEffects = 10
	ignoredStatus        = "!!"
)

type CredentialState string

const (
	CredentialUntracked CredentialState = "untracked"
	CredentialChanged   CredentialState = "changed, not staged"
	CredentialStaged    CredentialState = "staged"
	CredentialUnpushed  CredentialState = "in a commit that is not pushed yet"
)

type CredentialFile struct {
	Path  string
	State CredentialState
}

type CredentialFiles struct {
	Folder  string
	Files   []CredentialFile
	Pushes  bool
	Problem string
}

type gitPublish struct {
	folder    dirState
	unclear   bool
	stages    bool
	untracked bool
	ignored   bool
	specs     []string
	push      int
	moved     bool
	refs      []string
}

var (
	addOptions    = valueOptions("", "chmod", "pathspec-from-file")
	commitOptions = optGrammar{value: "mFCct", optional: "uS", long: map[string]optKind{"message": optValue, "file": optValue, "author": optValue,
		"date": optValue, "template": optValue, "reuse-message": optValue, "reedit-message": optValue, "fixup": optValue, "squash": optValue,
		"cleanup": optValue, "trailer": optValue, "pathspec-from-file": optValue}}
	plainRef = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./@{}^~-]*$`)
)

func longOption(opts []option, full string) bool {
	return slices.ContainsFunc(opts, func(o option) bool { return len(o.name) > 3 && strings.HasPrefix(full, o.name) })
}

func (a *analyzer) noteGitPublish(args []string) {
	opts, start, _ := scanOptions(gitGlobalOptions, args)
	if a.remoteShell || start == len(args) {
		return
	}
	rest := args[start+1:]
	folder := a.gitFolder(args)
	p := gitPublish{folder: folder, unclear: a.gitUnclear(opts, folder), push: -1}
	switch args[start] {
	case "add", "stage":
		own, operands := scanPermuted(addOptions, rest)
		p.untracked = !hasOption(own, "u") && !longOption(own, "--update")
		p.ignored = hasOption(own, "f") || longOption(own, "--force")
		p.specs = pathspecs(own, operands)
		p.stages = p.specs != nil || !p.untracked || hasOption(own, "A") || longOption(own, "--all") || longOption(own, "--no-ignore-removal")
	case "commit":
		own, operands := scanPermuted(commitOptions, rest)
		p.specs = pathspecs(own, operands)
		p.stages = p.specs != nil || hasOption(own, "a") || longOption(own, "--all")
	case "push":
		own, operands := scanPermuted(pushOptions, rest)
		p.moved = a.branchMoved
		p.push, p.refs = len(a.result.facts.pushes)-1, pushedRefs(own, operands)
	default:
		return
	}
	a.result.facts.gitPublish = append(a.result.facts.gitPublish, p)
}

var branchKeepingVerbs = []string{"add", "stage", "push", "status", "diff", "log", "show", "rev-parse", "rev-list", "ls-files", "ls-tree", "ls-remote", "cat-file",
	"describe", "shortlog", "blame", "grep", "version", "help", "remote", "config", "rm", "mv", "restore", "clean", "merge-base", "for-each-ref",
	"diff-tree", "diff-index", "check-ignore", "name-rev", "range-diff", "whatchanged", "count-objects", "gc", "init", "apply", "archive", "clone"}

func movesBranch(key string, args []string) bool {
	if key == "gh" {
		_, operands := scanPermuted(valueOptions("R", "repo"), args)
		return len(operands) > 1 && (operands[0] == "pr" && (operands[1] == "checkout" || operands[1] == "co") || operands[0] == "repo" && operands[1] == "sync")
	}
	_, start, _ := scanOptions(gitGlobalOptions, args)
	if key != "git" || start == len(args) || slices.Contains(branchKeepingVerbs, args[start]) {
		return false
	}
	rest := args[start+1:]
	switch args[start] {
	case "commit":
		opts, _ := scanPermuted(commitOptions, rest)
		return longOption(opts, "--amend")
	case "fetch":
		return slices.ContainsFunc(looseOperands(rest)[min(1, len(looseOperands(rest))):], func(s string) bool { return strings.ContainsAny(s, ":"+dynMark) })
	case "stash":
		return slices.Contains(rest, "branch")
	case "tag":
		opts, operands := scanPermuted(valueOptions("mFu", "message", "file", "local-user", "cleanup"), rest)
		return hasOption(opts, "f", "--force", "d", "--delete") || len(operands) > 1 && gitChanges(args[start:])
	}
	return gitChanges(args[start:])
}

func pathspecs(opts []option, operands []string) []string {
	if longOption(opts, "--pathspec-from-file") || slices.ContainsFunc(operands, func(s string) bool { return strings.Contains(s, dynMark) }) {
		return []string{":/"}
	}
	return operands
}

func pushedRefs(opts []option, operands []string) []string {
	var refs []string
	for i, spec := range operands {
		source, _, _ := strings.Cut(strings.TrimPrefix(spec, "+"), ":")
		if i > 0 && source != "" && source != "tag" {
			refs = append(refs, source)
		}
	}
	switch {
	case hasOption(opts, "--mirror"):
		return []string{"--all"}
	case hasOption(opts, "--all", "--branches"):
		return []string{"--branches"}
	case len(refs) == 0:
		refs = []string{"HEAD"}
	}
	if hasOption(opts, "--tags") {
		refs = append(refs, "--tags")
	}
	return refs
}

func credentialFile(name string) bool {
	return path.Base(name) != secrets.PublicCertificates && secrets.IsCredentialTarget("/"+name)
}

func (e gitEntry) credentialState() CredentialState {
	switch {
	case e.status == untrackedStatus, e.status == ignoredStatus:
		return CredentialUntracked
	case e.status[0] != ' ' && e.status[0] != 'D':
		return CredentialStaged
	case e.wouldStage():
		return CredentialChanged
	}
	return ""
}

func (e gitEntry) wouldStage() bool { return e.status[1] != ' ' && e.status[1] != 'D' }

func (x *Execution) checkGitPublish(ctx context.Context) error {
	x.credentials = nil
	var staged []string
	for _, p := range x.assessment.facts.gitPublish {
		found, adds := x.credentialFiles(ctx, p)
		for _, path := range adds {
			if !slices.Contains(staged, path) {
				staged = append(staged, path)
			}
		}
		x.addCredentials(found)
	}
	rank := func(f CredentialFile) int {
		if f.State != CredentialUnpushed && slices.Contains(staged, f.Path) {
			return 1
		}
		return slices.Index([]CredentialState{CredentialUnpushed, "", CredentialStaged, CredentialChanged, CredentialUntracked}, f.State)
	}
	for _, found := range x.credentials {
		slices.SortStableFunc(found.Files, func(f, g CredentialFile) int { return rank(f) - rank(g) })
	}
	for i, path := range staged {
		if i == maxCredentialEffects {
			break
		}
		x.addRuntimeEffect(sp.SettingCredentialAccess, stagesCredential, path)
	}
	if len(staged) == 0 {
		return nil
	}
	if x.assessment.Decision == sp.DecisionDeny {
		return ErrDenied
	}
	return x.findRoute()
}

func (x *Execution) addCredentials(found CredentialFiles) {
	at := slices.IndexFunc(x.credentials, func(c CredentialFiles) bool { return c.Folder == found.Folder && c.Problem == found.Problem })
	if at < 0 {
		x.credentials = append(x.credentials, found)
		return
	}
	known := &x.credentials[at]
	known.Pushes = known.Pushes || found.Pushes
	for _, file := range found.Files {
		if !slices.Contains(known.Files, file) {
			known.Files = append(known.Files, file)
		}
	}
}

func (x *Execution) credentialFiles(ctx context.Context, p gitPublish) (found CredentialFiles, adds []string) {
	found = CredentialFiles{Folder: p.folder.dir, Pushes: p.push >= 0}
	if p.unclear || x.assessment.facts.movesGit {
		found.Problem = gitMovedProblem
		return found, nil
	}
	root, entries, err := x.gitStatus(ctx, p.folder.dir)
	if errors.Is(err, errNoGitScene) {
		err = nil
	}
	if err == nil && root == "" {
		found.Problem = noRepositoryProblem
		return found, nil
	}
	if err == nil && p.stages {
		adds, err = x.stagedBy(ctx, p, root, entries)
	}
	found.Folder = x.repositoryFolder(root)
	for _, e := range entries {
		if state := e.credentialState(); state != "" && credentialFile(e.name) {
			found.Files = append(found.Files, CredentialFile{x.projectPath(filepath.Join(root, filepath.FromSlash(e.name))), state})
		}
	}
	if err == nil && p.push >= 0 && (p.moved || x.assessment.facts.repeats && x.assessment.facts.movesBranch) {
		found.Problem = branchMovedProblem
	} else if err == nil && p.push >= 0 && !x.pushes[p.push].read {
		found.Problem = x.pushes[p.push].target.Problem
	} else if err == nil && p.push >= 0 {
		var names []string
		names, err = x.engine.unpushedCredentials(ctx, p, root, x.pushes[p.push].remote)
		for _, name := range names {
			found.Files = append(found.Files, CredentialFile{x.projectPath(filepath.Join(root, filepath.FromSlash(name))), CredentialUnpushed})
		}
	}
	if err != nil {
		found.Problem = gitReadProblem
	}
	return found, adds
}

func (x *Execution) stagedBy(ctx context.Context, p gitPublish, root string, entries []gitEntry) ([]string, error) {
	if p.specs != nil || p.ignored {
		var err error
		if entries, err = x.engine.gitStatusOf(ctx, p.folder.dir, root, p.specs, p.ignored); err != nil {
			return nil, err
		}
	}
	var adds []string
	for _, e := range entries {
		isNew := e.status == untrackedStatus || e.status == ignoredStatus
		if e.wouldStage() && credentialFile(e.name) && (p.untracked || !isNew) {
			adds = append(adds, x.projectPath(filepath.Join(root, filepath.FromSlash(e.name))))
		}
	}
	return adds, nil
}

func (engine *Engine) gitStatusOf(ctx context.Context, folder, root string, specs []string, ignored bool) ([]gitEntry, error) {
	if engine.Scene != nil {
		return engine.Scene.gitEntriesUnder(folder, root, specs), nil
	}
	folder, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return nil, err
	}
	settings, err := engine.filtersOff(ctx, folder, root, true)
	if err != nil {
		return nil, err
	}
	args := []string{"status", "--porcelain", "-z", "--no-renames", "--untracked-files=all"}
	if ignored {
		args = append(args, "--ignored")
	}
	text, code, err := engine.runGit(ctx, gitRun{folder: folder, root: root, userConfig: true, settings: settings}, append(append(args, "--"), specs...)...)
	if err == nil && code != 0 {
		err = fmt.Errorf("git status exited with status %d", code)
	}
	return parseGitStatus(text), err
}

func (engine *Engine) unpushedCredentials(ctx context.Context, p gitPublish, root, remote string) ([]string, error) {
	if scene := engine.Scene; scene != nil {
		if scene.Work == nil {
			return nil, nil
		}
		return slices.DeleteFunc(slices.Clone(scene.Work.Unpushed), func(name string) bool { return !credentialFile(name) }), nil
	}
	if strings.ContainsAny(remote, "*?[") {
		return nil, errors.New("the push destination is not known")
	}
	for _, ref := range p.refs {
		if !strings.HasPrefix(ref, "--") && !plainRef.MatchString(ref) {
			return nil, errors.New("the pushed branch is not known")
		}
	}
	folder, err := filepath.EvalSymlinks(p.folder.dir)
	if err != nil {
		return nil, err
	}
	names := func(refs []string) (string, int, error) {
		args := append([]string{"log", "-c", "-z", "--format=", "--name-only", "--no-renames", "--diff-filter=d"}, refs...)
		if remote != "" {
			args = append(args, "--not", "--remotes="+remote)
		}
		return engine.git(ctx, folder, root, true, nil, append(args, "--")...)
	}
	text, code, err := names(p.refs)
	if err == nil && code != 0 {
		text, code, err = names([]string{"HEAD"})
	}
	if err == nil && code != 0 {
		var refs string
		refs, code, err = engine.git(ctx, folder, root, true, nil, "for-each-ref", "--count=1", "--format=%(refname)")
		if err == nil && strings.TrimSpace(refs) != "" {
			err = errors.New("git could not list the commits")
		}
		text = ""
	}
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("git exited with status %d", code)
	}
	var found []string
	for _, name := range strings.Split(text, "\x00") {
		if name = strings.TrimLeft(name, "\n"); name != "" && credentialFile(name) && !slices.Contains(found, name) {
			found = append(found, name)
		}
	}
	return found, nil
}

func (x *Execution) CredentialFiles() []CredentialFiles { return slices.Clone(x.credentials) }

func (x *Execution) boundCredentials() []string {
	var out []string
	for _, c := range x.credentials {
		hash := sha256.Sum256(fmt.Appendf(nil, "%q %q %q", c.Folder, c.Files, c.Problem))
		out = append(out, hex.EncodeToString(hash[:]))
	}
	return out
}
