// Finds what a project command would delete, using hardened Git in the read sandbox.

package shell

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
)

const (
	gitCheckTimeout  = 5 * time.Second
	gitOutputCap     = 8 << 20
	maxDeleteFolders = 16
)

type deletion struct {
	path  string
	known bool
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

type gitRun struct {
	folder, root string
	userConfig   bool
	settings     [][2]string
	literalPaths bool
}

func (engine *Engine) git(ctx context.Context, folder, root string, userConfig bool, settings [][2]string, args ...string) (string, int, error) {
	return engine.runGit(ctx, gitRun{folder: folder, root: root, userConfig: userConfig, settings: settings, literalPaths: true}, args...)
}

func (engine *Engine) runGit(ctx context.Context, run gitRun, args ...string) (string, int, error) {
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
	vars := gitEnv(env.Vars, run.settings...)
	if run.userConfig {
		vars = slices.DeleteFunc(vars, func(kv string) bool {
			return strings.HasPrefix(kv, "GIT_CONFIG_GLOBAL=") || strings.HasPrefix(kv, "GIT_CONFIG_NOSYSTEM=")
		})
	}
	if run.literalPaths {
		vars = append(vars, "GIT_NOGLOB_PATHSPECS=1", "GIT_ICASE_PATHSPECS=1")
	}
	p, err := runner.Prepare(ctx, sandbox.Spec{
		Tier: sandbox.TierA, Argv: gitArgv(append([]string{r.RealPath}, args...)), Dir: run.folder, Env: vars,
		ReadRoots: []string{run.folder, run.root}, Local: true,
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

func (engine *Engine) filtersOff(ctx context.Context, folder, root string, userConfig bool) ([][2]string, error) {
	names, code, err := engine.git(ctx, folder, root, userConfig, nil, "config", "-z", "--name-only", "--get-regexp", `^filter\.`)
	if err != nil {
		return nil, err
	}
	if code > 1 {
		return nil, fmt.Errorf("git config exited with status %d", code)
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
	return settings, nil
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

func (x *Execution) boundDeletes() []string {
	var bound []string
	for _, d := range x.deletes {
		bound = append(bound, string(d.State)+": "+d.Path)
	}
	return bound
}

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
		if scene := x.engine.Scene; scene != nil {
			if state, known := scene.Deletes[d.path]; known {
				x.deletes[i].State = state
			}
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
	settings, err := engine.filtersOff(ctx, g.folder, root, false)
	if err != nil {
		return all(DeleteUnchecked)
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
