// Finds where a git push in a project command would send its commits.

package shell

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

type gitPush struct {
	folder   dirState
	remote   string
	unclear  bool
	rerouted bool
}

var pushOptions = valueOptions("o", "push-option", "repo", "receive-pack", "exec")

func (a *analyzer) notePush(args []string) {
	opts, start, _ := scanOptions(gitGlobalOptions, args)
	if a.remoteShell || start == len(args) {
		return
	}
	f := &a.result.facts
	switch args[start] {
	case "init", "clone", "submodule":
		f.changesRemotes = true
	case "remote":
		_, operands := scanPermuted(optGrammar{}, args[start+1:])
		f.changesRemotes = f.changesRemotes || len(operands) > 0 && operands[0] != "show" && operands[0] != "get-url"
	case "config":
		f.movesGit = f.movesGit || writesGitConfig(args[start+1:])
	case "push":
		values, operands := scanPermuted(pushOptions, args[start+1:])
		push := gitPush{folder: a.gitFolder(args), remote: optionValue(values, "--repo")}
		if len(operands) > 0 {
			push.remote = operands[0]
		}
		push.unclear = strings.Contains(push.remote, dynMark) || a.gitUnclear(opts, push.folder)
		push.rerouted = a.sets(redirectsPush)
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
	if scene := engine.Scene; scene != nil {
		return scene.pushURLs(engine.Options.Dir, scene.StartRemotes), nil
	}
	return engine.pushURLs(ctx, engine.Options.Dir)
}

func (engine *Engine) pushURLs(ctx context.Context, folder string, settings ...[2]string) (PushURLs, error) {
	if scene := engine.Scene; scene != nil {
		return scene.pushURLs(engine.Options.Dir, scene.Remotes), nil
	}
	folder, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return PushURLs{}, err
	}
	found := PushURLs{Root: repositoryRoot(folder), Remotes: make(map[string][]string)}
	if found.Root == "" {
		return found, nil
	}
	text, code, err := engine.git(ctx, folder, found.Root, true, settings, "remote", "-v")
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
	if engine.Scene != nil {
		return "origin", nil
	}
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

func (engine *Engine) unnamedPushURLs(ctx context.Context, folder, url string) ([]string, error) {
	if engine.Scene != nil {
		return []string{url}, nil
	}
	name := "cvkeharness-" + strings.ToLower(rand.Text())
	found, err := engine.pushURLs(ctx, folder, [2]string{"remote." + name + ".url", url})
	if err == nil && len(found.Remotes[name]) == 0 {
		err = errors.New("git did not show the push URL")
	}
	return found.Remotes[name], err
}

type pushState struct {
	target PushTarget
	root   string
	remote string
	read   bool
}

func (x *Execution) loadPushes() {
	f := x.assessment.facts
	ctx, cancel := context.WithTimeout(context.Background(), gitCheckTimeout)
	defer cancel()
	x.pushes = make([]pushState, len(f.pushes))
	for i, push := range f.pushes {
		if push.unclear || f.changesRemotes || f.movesGit {
			x.pushes[i].target = PushTarget{Remote: shown(push.remote), Problem: gitMovedProblem}
			continue
		}
		x.pushes[i] = x.engine.pushState(ctx, push)
		if x.pushes[i].remote = x.pushes[i].target.Remote; x.pushes[i].target.Problem == "" {
			x.pushes[i].read = true
			if push.rerouted || f.movesPush {
				x.pushes[i].target = PushTarget{Remote: x.pushes[i].remote, Problem: "the command itself changes how Git connects"}
			}
		}
	}
}

func (engine *Engine) pushState(ctx context.Context, push gitPush) pushState {
	remote := push.remote
	now, err := engine.pushURLs(ctx, push.folder.dir)
	if err == nil && now.Root == "" {
		return pushState{target: PushTarget{Remote: remote, Problem: noRepositoryProblem}}
	}
	if err == nil && remote == "" {
		remote, err = engine.defaultRemote(ctx, push.folder.dir, now)
	}
	urls, named := now.Remotes[remote]
	if err == nil && !named {
		urls, err = engine.unnamedPushURLs(ctx, push.folder.dir, remote)
	}
	switch {
	case err != nil:
		return pushState{target: PushTarget{Remote: push.remote, Problem: "Git could not read it"}, root: now.Root}
	case !named:
		remote = ""
	}
	return pushState{target: PushTarget{Remote: remote, URLs: urls}, root: now.Root}
}

func (x *Execution) PushTargets(recorded PushURLs) []PushTarget {
	var out []PushTarget
	for _, push := range x.pushes {
		target := push.target
		target.URLs = slices.Clone(target.URLs)
		if target.Problem == "" && target.Remote != "" && push.root == recorded.Root {
			target.Recorded = recorded.Remotes[target.Remote]
		}
		out = append(out, target)
	}
	return out
}

func (x *Execution) boundPushes() []string {
	var out []string
	for _, push := range x.pushes {
		hash := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %q", push.root, push.target.Remote, push.target.URLs, push.target.Problem))
		out = append(out, hex.EncodeToString(hash[:]))
	}
	return out
}
