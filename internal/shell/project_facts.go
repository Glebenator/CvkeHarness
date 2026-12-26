// Gathers what a project command would delete, push and run, using hardened Git in the read sandbox.

package shell

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/sandbox"
)

const (
	gitCheckTimeout  = 5 * time.Second
	gitOutputCap     = 8 << 20
	maxDeleteFolders = 16
	maxScriptText    = 8 << 10
)

type deletion struct {
	path  string
	known bool
}

type gitPush struct {
	folder  dirState
	remote  string
	unclear bool
}

func (a *analyzer) noteDelete(value string) {
	target := cleanTarget(a.opts.Dir, value, false)
	if strings.HasSuffix(value, "/") {
		if real, err := filepath.EvalSymlinks(target); err == nil {
			target = real
		}
	}
	d := deletion{path: shown(target), known: target != "" && !strings.Contains(value, dynMark) && !a.floating(value, false)}
	if !slices.Contains(a.result.facts.deletes, d) {
		a.result.facts.deletes = append(a.result.facts.deletes, d)
	}
}

func (a *analyzer) noteScript(value string) {
	if a.remoteShell || value == "" || value == "." || strings.Contains(value, dynMark) || a.floating(value, false) {
		return
	}
	if path := cleanTarget(a.opts.Dir, fileOperand(value), false); !slices.Contains(a.result.facts.scripts, path) {
		a.result.facts.scripts = append(a.result.facts.scripts, path)
	}
}

type interpreterGrammar struct {
	options optGrammar
	inline  []string
}

var interpreterGrammars = map[string]interpreterGrammar{
	"python": {valueOptions("WXcm"), []string{"c", "m"}},
	"node":   {valueOptions("repC", "require", "import", "eval", "print", "conditions"), []string{"e", "p", "--eval", "--print"}},
	"ruby":   {valueOptions("IreCEFKTx"), []string{"e"}},
	"perl":   {valueOptions("IeEMm"), []string{"e", "E"}},
}

func (a *analyzer) interpretedScript(key string, args []string) {
	if strings.HasPrefix(key, "python") {
		key = "python"
	}
	g, ok := interpreterGrammars[key]
	if !ok {
		return
	}
	opts, start, _ := scanOptions(g.options, args)
	if start < len(args) && !hasOption(opts, g.inline...) {
		a.noteScript(args[start])
	}
}

var pushOptions = valueOptions("o", "push-option", "repo", "receive-pack", "exec")

func (a *analyzer) notePush(args []string) {
	opts, start, _ := scanOptions(gitGlobalOptions, args)
	if a.remoteShell || start == len(args) {
		return
	}
	f := &a.result.facts
	switch args[start] {
	case "remote", "config", "init", "clone", "submodule":
		f.changesRemotes = true
	case "push":
		values, operands := scanPermuted(pushOptions, args[start+1:])
		push := gitPush{folder: a.gitFolder(args), remote: optionValue(values, "--repo")}
		if len(operands) > 0 {
			push.remote = operands[0]
		}
		push.unclear = !push.folder.known || strings.Contains(push.remote, dynMark) || len(a.vars) != 0 ||
			hasOption(opts, "c", "--config-env", "--git-dir", "--work-tree", "--namespace", "--exec-path")
		f.pushes = append(f.pushes, push)
	}
}

func (engine *Engine) git(ctx context.Context, folder, root string, userConfig bool, settings [][2]string, args ...string) (string, int, error) {
	runner := engine.runner()
	if !runner.Status().Available {
		return "", 0, sandbox.ErrUnavailable
	}
	r, err := engine.resolve("git")
	if err != nil {
		return "", 0, err
	}
	if !r.SystemOwned {
		return "", 0, errors.New("git is not a system program")
	}
	env, err := proc.Env(proc.TierA, proc.EnvOptions{Scrub: engine.Env.Scrub, TempRoot: engine.Env.TempRoot, LookupEnv: engine.Env.LookupEnv})
	if err != nil {
		return "", 0, err
	}
	defer env.Cleanup()
	vars := gitEnv(env.Vars, settings...)
	if userConfig {
		vars = slices.DeleteFunc(vars, func(kv string) bool {
			return strings.HasPrefix(kv, "GIT_CONFIG_GLOBAL=") || strings.HasPrefix(kv, "GIT_CONFIG_NOSYSTEM=")
		})
	}
	vars = append(vars, "GIT_NOGLOB_PATHSPECS=1", "GIT_ICASE_PATHSPECS=1")
	p, err := runner.Prepare(ctx, sandbox.Spec{
		Tier: sandbox.TierA, Argv: gitArgv(append([]string{r.RealPath}, args...)), Dir: folder, Env: vars,
		ReadRoots: []string{folder, root}, Local: true,
	})
	if err != nil {
		return "", 0, err
	}
	if p == nil || p.Cmd == nil {
		return "", 0, errors.New("shell sandbox returned no command")
	}
	if p.Cleanup != nil {
		defer p.Cleanup()
	}
	out, err := proc.Run(ctx, proc.Options{Tier: proc.TierA, StdoutCap: gitOutputCap, StderrCap: captureMargin}, p.Cmd)
	switch {
	case err != nil:
		return "", 0, err
	case ctx.Err() != nil:
		return "", 0, ctx.Err()
	case out.Stages[0].Err != nil:
		return "", 0, out.Stages[0].Err
	case out.StdoutTruncated:
		return "", 0, errors.New("git printed too much")
	}
	return string(out.Stdout), out.ExitCode(), nil
}

func repositoryRoot(folder string) string {
	for {
		if _, err := os.Lstat(filepath.Join(folder, ".git")); err == nil {
			return folder
		}
		parent := filepath.Dir(folder)
		if parent == folder {
			return ""
		}
		folder = parent
	}
}

type DeleteState string

const (
	DeleteMissing     DeleteState = "does not exist"
	DeleteIgnored     DeleteState = "is ignored by Git"
	DeleteCommitted   DeleteState = "has no uncommitted work"
	DeleteUncommitted DeleteState = "has uncommitted work"
	DeleteSubmodule   DeleteState = "holds a Git submodule"
	DeleteNoGit       DeleteState = "is not in a Git repository"
	DeleteUnchecked   DeleteState = "could not be checked with Git"
)

type DeleteTarget struct {
	Path  string
	State DeleteState
}

type deleteGroup struct {
	folder  string
	specs   []string
	targets []int
	real    []string
}

func (x *Execution) DeleteTargets() []DeleteTarget { return slices.Clone(x.deletes) }

func (x *Execution) checkDeletes() string {
	f := x.assessment.facts
	if len(f.deletes) == 0 {
		return ""
	}
	x.deletes = nil
	var groups []*deleteGroup
	for i, d := range f.deletes {
		x.deletes = append(x.deletes, DeleteTarget{Path: d.path, State: DeleteUnchecked})
		if !d.known {
			continue
		}
		info, err := os.Lstat(d.path)
		if errors.Is(err, fs.ErrNotExist) {
			x.deletes[i].State = DeleteMissing
		}
		if err != nil {
			continue
		}
		folder, name := filepath.Dir(d.path), "./"+filepath.Base(d.path)
		if info.IsDir() && sameFolder(d.path, x.engine.Options.Dir) {
			folder, name = d.path, "."
		}
		if folder, err = filepath.EvalSymlinks(folder); err != nil {
			continue
		}
		at := slices.IndexFunc(groups, func(g *deleteGroup) bool { return g.folder == folder })
		if at < 0 {
			at = len(groups)
			groups = append(groups, &deleteGroup{folder: folder})
		}
		g := groups[at]
		g.specs, g.targets, g.real = append(g.specs, name), append(g.targets, i), append(g.real, filepath.Join(folder, name))
	}
	ctx, cancel := context.WithTimeout(context.Background(), gitCheckTimeout)
	defer cancel()
	if len(groups) <= maxDeleteFolders {
		for _, g := range groups {
			for i, state := range x.engine.deleteStates(ctx, g) {
				x.deletes[g.targets[i]].State = state
			}
		}
	}
	has := func(state DeleteState) bool {
		return slices.ContainsFunc(x.deletes, func(d DeleteTarget) bool { return d.State == state })
	}
	switch {
	case has(DeleteUncommitted), has(DeleteSubmodule):
		return "it may delete work that Git cannot restore"
	case has(DeleteUnchecked):
		return "Git could not check what it deletes"
	case has(DeleteNoGit) && f.recursive:
		return "it deletes a folder that is not in a Git repository"
	}
	return ""
}

func (engine *Engine) deleteStates(ctx context.Context, g *deleteGroup) []DeleteState {
	all := func(state DeleteState) []DeleteState { return slices.Repeat([]DeleteState{state}, len(g.specs)) }
	root := repositoryRoot(g.folder)
	if root == "" {
		return all(DeleteNoGit)
	}
	names, code, err := engine.git(ctx, g.folder, root, false, nil, "config", "-z", "--name-only", "--get-regexp", `^filter\.`)
	if err != nil || code > 1 {
		return all(DeleteUnchecked)
	}
	var settings [][2]string
	for _, name := range strings.Split(names, "\x00") {
		switch {
		case strings.HasSuffix(name, ".required"):
			settings = append(settings, [2]string{name, "false"})
		case name != "":
			settings = append(settings, [2]string{name, ""})
		}
	}
	status, code, err := engine.git(ctx, g.folder, root, false, settings,
		append([]string{"status", "--porcelain", "-z", "--no-renames", "--untracked-files=all", "--"}, g.specs...)...)
	if err != nil || code != 0 {
		return all(DeleteUnchecked)
	}
	tracked, code, err := engine.git(ctx, g.folder, root, false, settings, append([]string{"ls-files", "-s", "-z", "--"}, g.specs...)...)
	if err != nil || code != 0 {
		return all(DeleteUnchecked)
	}
	states := all(DeleteIgnored)
	mark := func(name string, state DeleteState) bool {
		found := false
		for i, target := range g.real {
			if keyUnder(name, target) || keyUnder(target, name) {
				states[i], found = state, true
			}
		}
		return found
	}
	var submodules []string
	for _, entry := range strings.Split(tracked, "\x00") {
		if mode, name, ok := strings.Cut(entry, "\t"); ok {
			name = filepath.Join(g.folder, filepath.FromSlash(name))
			mark(name, DeleteCommitted)
			if strings.HasPrefix(mode, "160000 ") {
				submodules = append(submodules, name)
			}
		}
	}
	for _, name := range submodules {
		mark(name, DeleteSubmodule)
	}
	for _, entry := range strings.Split(status, "\x00") {
		if len(entry) > 3 && !mark(filepath.Join(root, filepath.FromSlash(entry[3:])), DeleteUncommitted) {
			return all(DeleteUncommitted)
		}
	}
	return states
}

type PushURLs struct {
	Root    string
	Remotes map[string][]string
}

type PushTarget struct {
	Remote   string
	URLs     []string
	Recorded []string
	Problem  string
}

func (engine *Engine) PushURLs() (PushURLs, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gitCheckTimeout)
	defer cancel()
	return engine.pushURLs(ctx, engine.Options.Dir)
}

func (engine *Engine) pushURLs(ctx context.Context, folder string) (PushURLs, error) {
	folder, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return PushURLs{}, err
	}
	found := PushURLs{Root: repositoryRoot(folder), Remotes: make(map[string][]string)}
	if found.Root == "" {
		return found, nil
	}
	text, code, err := engine.git(ctx, folder, found.Root, true, nil, "remote", "-v")
	if err != nil || code != 0 {
		return PushURLs{}, errors.Join(err, fmt.Errorf("git remote exited with status %d", code))
	}
	for _, line := range strings.Split(text, "\n") {
		remote, url, ok := strings.Cut(line, "\t")
		if url, push := strings.CutSuffix(url, " (push)"); ok && push {
			found.Remotes[remote] = append(found.Remotes[remote], url)
		}
	}
	return found, nil
}

func (engine *Engine) defaultRemote(ctx context.Context, folder string, now PushURLs) (string, error) {
	text, code, err := engine.git(ctx, folder, now.Root, true, nil, "for-each-ref", "--format=%(HEAD)%(push:remotename)", "refs/heads")
	if err != nil || code != 0 {
		return "", errors.Join(err, fmt.Errorf("git for-each-ref exited with status %d", code))
	}
	for _, line := range strings.Split(text, "\n") {
		if remote, ok := strings.CutPrefix(line, "*"); ok && remote != "" {
			return remote, nil
		}
	}
	if len(now.Remotes) == 1 {
		for remote := range now.Remotes {
			return remote, nil
		}
	}
	return "origin", nil
}

func (x *Execution) PushTargets(recorded PushURLs) []PushTarget {
	f := x.assessment.facts
	if len(f.pushes) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), gitCheckTimeout)
	defer cancel()
	out := make([]PushTarget, len(f.pushes))
	for i, push := range f.pushes {
		out[i] = PushTarget{Remote: shown(push.remote)}
		if push.unclear || f.changesRemotes || f.setsVariable {
			out[i].Problem = "the command itself changes which repository or settings Git uses"
			continue
		}
		now, err := x.engine.pushURLs(ctx, push.folder.dir)
		if err == nil && now.Root != "" && push.remote == "" {
			out[i].Remote, err = x.engine.defaultRemote(ctx, push.folder.dir, now)
		}
		switch {
		case err != nil:
			out[i].Problem = "Git could not read it"
			continue
		case now.Root == "":
			out[i].Problem = "the folder is not in a Git repository"
			continue
		}
		urls, named := now.Remotes[out[i].Remote]
		if !named {
			urls = []string{out[i].Remote}
			out[i].Remote = ""
		}
		out[i].URLs = urls
		if named && now.Root == recorded.Root {
			out[i].Recorded = recorded.Remotes[out[i].Remote]
		}
	}
	return out
}

type Script struct {
	Path      string
	SHA256    string
	Text      string
	Truncated bool
	Problem   string
}

func (x *Execution) Scripts() []Script { return slices.Clone(x.scripts) }

func (x *Execution) loadScripts() {
	opts := x.engine.Options
	project, ok := realPath(opts.Dir)
	fsys, err := safefs.New(safefs.Options{Protected: &opts.Protected})
	if !ok || err != nil {
		return
	}
	for _, path := range x.assessment.facts.scripts {
		real, ok := realPath(path)
		if !ok || !x.assessment.within(real, project) {
			continue
		}
		x.scripts = append(x.scripts, readScript(fsys, path))
	}
}

func readScript(fsys *safefs.FS, path string) Script {
	s := Script{Path: path}
	f, err := fsys.OpenFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.Problem = "it does not exist"
		return s
	case errors.Is(err, safefs.ErrProtected):
		s.Problem = "it may hold credentials"
		return s
	case err != nil:
		s.Problem = "it could not be read"
		return s
	}
	defer f.Close()
	hash := sha256.New()
	head, err := io.ReadAll(io.TeeReader(io.LimitReader(f, maxScriptText+captureMargin), hash))
	rest, restErr := io.Copy(hash, f)
	if err != nil || restErr != nil {
		s.Problem = "it could not be read"
		return s
	}
	s.SHA256 = hex.EncodeToString(hash.Sum(nil))
	if slices.Contains(head, 0) || !utf8.Valid(head) && rest == 0 {
		s.Problem = "it is not a text file"
		return s
	}
	text, omitted := clipStream(head, int64(len(head))+rest, rest > 0, maxScriptText)
	s.Text, s.Truncated = strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && !unicode.IsPrint(r) {
			return '�'
		}
		return r
	}, text), omitted > 0
	return s
}

func (x *Execution) boundScripts() []string {
	var out []string
	for _, s := range x.scripts {
		out = append(out, s.Path, s.SHA256, s.Problem)
	}
	return out
}
