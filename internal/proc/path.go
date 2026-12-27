// Resolves executable paths against the trusted PATH list and checks system ownership.

package proc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var (
	ErrNotFound  = errors.New("proc: executable not found in trusted PATH")
	ErrInProject = errors.New("proc: executable is inside the project folder")
)

func TrustedPath() []string { return append([]string(nil), trustedPath()...) }

func trustedPathEnv(more ...string) string {
	return strings.Join(append(TrustedPath(), more...), string(os.PathListSeparator))
}

func UserToolPath(pathEnv, project string) []string {
	var out []string
	for _, dir := range filepath.SplitList(pathEnv) {
		if !filepath.IsAbs(dir) {
			continue
		}
		dir = filepath.Clean(dir)
		if slices.Contains(out, dir) || slices.Contains(trustedPath(), dir) {
			continue
		}
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			continue
		}
		info, err := os.Stat(real)
		if err != nil || !info.IsDir() || !ownerOnly(info) || holds(project, dir) || holds(project, real) {
			continue
		}
		out = append(out, dir)
	}
	return out
}

func FindUserTool(name, pathEnv string, projects ...string) (tool, searchPath string, err error) {
	inProject := func(path string) bool {
		return slices.ContainsFunc(projects, func(p string) bool { return holds(p, path) })
	}
	find := func(dir string) (string, bool) {
		for _, c := range candidates(filepath.Join(dir, name)) {
			if isExecutable(c) {
				return c, true
			}
		}
		return "", false
	}
	var dirs []string
	refused := false
	for _, dir := range filepath.SplitList(pathEnv) {
		if !filepath.IsAbs(dir) {
			continue
		}
		dir = filepath.Clean(dir)
		real, err := filepath.EvalSymlinks(dir)
		if err != nil || slices.Contains(dirs, dir) {
			continue
		}
		found, ok := find(dir)
		if inProject(dir) || inProject(real) {
			refused = refused || ok
			continue
		}
		dirs = append(dirs, dir)
		if !ok || tool != "" {
			continue
		}
		if target, err := filepath.EvalSymlinks(found); err != nil || inProject(target) {
			refused = true
			continue
		}
		tool = found
	}
	searchPath = strings.Join(dirs, string(os.PathListSeparator))
	switch {
	case tool != "":
		return tool, searchPath, nil
	case refused:
		return "", searchPath, fmt.Errorf("%w: %s", ErrInProject, name)
	}
	return "", searchPath, fmt.Errorf("%w: %s", ErrNotFound, name)
}

func holds(root, name string) bool {
	info, err := os.Stat(root)
	if err != nil {
		return false
	}
	for {
		if at, err := os.Stat(name); err == nil && os.SameFile(info, at) {
			return true
		}
		parent := filepath.Dir(name)
		if parent == name {
			return false
		}
		name = parent
	}
}

type Resolved struct {
	Path        string
	RealPath    string
	SystemOwned bool
}

func Resolve(name string) (Resolved, error) {
	path, err := LookPath(name)
	if err != nil {
		return Resolved{}, err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return Resolved{}, fmt.Errorf("proc: resolve %s: %w", path, err)
	}
	if real, err = filepath.Abs(real); err != nil {
		return Resolved{}, fmt.Errorf("proc: resolve %s: %w", path, err)
	}
	return Resolved{Path: path, RealPath: real, SystemOwned: systemOwned(real)}, nil
}

func LookPath(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("%w: empty name", ErrNotFound)
	}
	if strings.ContainsRune(name, '/') || strings.ContainsRune(name, filepath.Separator) {
		if !filepath.IsAbs(name) || filepath.Clean(name) != name {
			return "", fmt.Errorf("proc: %q must be a bare name or a clean absolute path", name)
		}
		for _, c := range candidates(name) {
			if isExecutable(c) {
				return c, nil
			}
		}
		return "", fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	for _, dir := range trustedPath() {
		for _, c := range candidates(filepath.Join(dir, name)) {
			if isExecutable(c) {
				return c, nil
			}
		}
	}
	return "", fmt.Errorf("%w: %s", ErrNotFound, name)
}
