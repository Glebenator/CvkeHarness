// Finds where a git push in a project command would send its commits.

package shell

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

type gitPush struct {
	folder  dirState
	remote  string
	unclear bool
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
