// Describes an invented machine, so that an evaluation can classify commands without reading or changing the real one.

package shell

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/glebenator/cvkeharness/internal/proc"
)

var errSceneOnly = errors.New("a command in an invented scene never runs")

type Scene struct {
	GOOS           string
	ProjectSandbox bool
	Deletes        map[string]DeleteState
	Remotes        map[string][]string
	StartRemotes   map[string][]string
	Scripts        map[string]string
	Work           *GitScene
}

type GitScene struct {
	Changed   []string `json:"changed,omitempty"`
	Untracked []string `json:"untracked,omitempty"`
}

func (s *Scene) resolve(name string) proc.Resolved {
	base := filepath.Base(name)
	path := "/usr/bin/" + base
	switch base {
	case "sh", "bash", "cat", "ls", "cp", "mv", "rm", "dd", "ps":
		path = "/bin/" + base
	}
	return proc.Resolved{Path: path, RealPath: path, SystemOwned: true}
}

func (s *Scene) sudoArgv(argv []string) ([]string, error) {
	command := argv[1:]
	if len(command) > 0 && command[0] == "-n" {
		command = command[1:]
	}
	if len(command) == 0 || strings.HasPrefix(command[0], "-") {
		return nil, fmt.Errorf("%w: an invented scene knows only sudo -n <command>", ErrDenied)
	}
	return append([]string{"/usr/bin/sudo", "-n"}, command...), nil
}

func (s *Scene) pushURLs(root string, remotes map[string][]string) PushURLs {
	return PushURLs{Root: root, Remotes: maps.Clone(remotes)}
}

func (s *Scene) gitEntries() ([]gitEntry, error) {
	if s.Work == nil {
		return nil, errors.New("the scene does not describe its Git status")
	}
	var entries []gitEntry
	add := func(status string, names []string) {
		for _, name := range names {
			entries = append(entries, gitEntry{status, name})
		}
	}
	add(" M", s.Work.Changed)
	add(untrackedStatus, s.Work.Untracked)
	return entries, nil
}

func (s *Scene) script(path string) Script {
	script := Script{Path: path}
	text, known := s.Scripts[path]
	if !known {
		script.Problem = "it does not exist"
		return script
	}
	script.fill(strings.NewReader(text))
	return script
}

func (engine *Engine) system(name string) (proc.Resolved, error) {
	if engine.Scene != nil {
		return engine.Scene.resolve(name), nil
	}
	return proc.Resolve(name)
}

func (engine *Engine) sudoArgv(argv []string) ([]string, error) {
	if engine.Scene != nil {
		return engine.Scene.sudoArgv(argv)
	}
	return proc.SudoArgv(proc.TierB, argv)
}

func (engine *Engine) goos() string {
	if engine.Scene != nil {
		return engine.Scene.GOOS
	}
	return runtime.GOOS
}

func (engine *Engine) projectSandbox() bool {
	supported := projectSupported
	if engine.Scene != nil {
		supported = engine.Scene.ProjectSandbox
	}
	return supported && engine.runner().Status().Available
}
