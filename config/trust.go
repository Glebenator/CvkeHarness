// Opens trusted configuration directories and files and reports path validation failures.

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

var (
	ErrNotDirectory = errors.New("not a directory")
	ErrDirWritable  = errors.New("directory is writable by group or others")
	ErrDirOwner     = errors.New("directory has untrusted owner")
)

type taggedError struct {
	sentinel error
	msg      string
}

func (e taggedError) Error() string { return e.msg }
func (e taggedError) Unwrap() error { return e.sentinel }

var trustedRoots []string

var beforeOpenDirHook func(path string, leaf bool)

func verifyDirIdentity(path string, want, got fs.FileInfo) error {
	if !sameFileInfo(want, got) {
		return fmt.Errorf("%s changed while it was being verified: %w", path, safefs.ErrChanged)
	}
	return nil
}

type TrustedDir struct {
	*safefs.Dir
	path  string
	info  fs.FileInfo
	chain []*safefs.Dir
}

func (t *TrustedDir) Info() fs.FileInfo {
	if t == nil {
		return nil
	}
	return t.info
}

func (t *TrustedDir) Close() error {
	if t == nil {
		return nil
	}
	var err error
	if t.Dir != nil {
		err = t.Dir.Close()
	}
	for i := len(t.chain) - 1; i >= 0; i-- {
		err = errors.Join(err, t.chain[i].Close())
	}
	return err
}

func OpenTrustedDir(dir string) (*TrustedDir, error) {
	td, err := openTrustedDir(dir)
	if err != nil {
		return nil, err
	}
	if ownershipChecks && !coveredByTrustedRoot(td.path) {
		if err := checkAncestorDir(td.path, td.info); err != nil {
			_ = td.Close()
			return nil, err
		}
	}
	return td, nil
}

func (t *TrustedDir) OpenChildDir(name string) (*TrustedDir, error) {
	if t == nil || t.Dir == nil {
		return nil, os.ErrInvalid
	}
	next := t.ChildPath(name)
	fi, err := t.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symlink: %w", next, safefs.ErrSymlink)
	}
	if !fi.IsDir() {
		return nil, taggedError{sentinel: ErrNotDirectory, msg: fmt.Sprintf("%s is not a directory", next)}
	}
	child, err := t.OpenDir(name)
	if err != nil {
		return nil, err
	}
	childInfo, err := child.Stat()
	if err != nil {
		_ = child.Close()
		return nil, err
	}
	if err := verifyDirIdentity(next, fi, childInfo); err != nil {
		_ = child.Close()
		return nil, err
	}
	if ownershipChecks && !coveredByTrustedRoot(next) {
		if err := checkAncestorDir(next, childInfo); err != nil {
			_ = child.Close()
			return nil, err
		}
	}
	return &TrustedDir{Dir: child, path: next, info: childInfo}, nil
}

func coveredByTrustedRoot(p string) bool {
	for _, root := range trustedRoots {
		if p == root || strings.HasPrefix(root, strings.TrimSuffix(p, string(filepath.Separator))+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func openTrustedDir(dir string) (*TrustedDir, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%s must be an absolute path", dir)
	}
	dir = filepath.Clean(dir)
	parent, base := filepath.Dir(dir), filepath.Base(dir)
	if parent == dir {
		return nil, fmt.Errorf("%s is the filesystem root; use a dedicated directory", dir)
	}

	resolver, err := safefsUnguarded(false).OpenDir(parent)
	if err != nil {
		return nil, err
	}
	realParent := resolver.RealPath()
	_ = resolver.Close()

	fsys := safefsUnguarded(true)
	root := filepath.VolumeName(realParent) + string(filepath.Separator)
	if ownershipChecks && !coveredByTrustedRoot(root) {
		fi, err := os.Lstat(root)
		if err != nil {
			return nil, err
		}
		if err := checkAncestorDir(root, fi); err != nil {
			return nil, err
		}
	}
	cur, err := fsys.OpenDir(root)
	if err != nil {
		return nil, err
	}
	td := &TrustedDir{}
	fail := func(err error) (*TrustedDir, error) {
		_ = cur.Close()
		_ = td.Close()
		return nil, err
	}

	var names []string
	for _, part := range strings.Split(strings.TrimPrefix(realParent, root), string(filepath.Separator)) {
		if part != "" {
			names = append(names, part)
		}
	}
	names = append(names, base)
	curPath := root
	for i, name := range names {
		next := filepath.Join(curPath, name)
		leaf := i == len(names)-1
		fi, err := cur.Lstat(name)
		if err != nil {
			return fail(err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			if leaf {
				return fail(fmt.Errorf("%s is a symlink: %w", next, safefs.ErrSymlink))
			}
			return fail(fmt.Errorf("%s changed while it was being verified: %w", next, safefs.ErrChanged))
		}
		if !fi.IsDir() {
			return fail(taggedError{sentinel: ErrNotDirectory, msg: fmt.Sprintf("%s is not a directory", next)})
		}
		if !leaf && ownershipChecks && !coveredByTrustedRoot(next) {
			if err := checkAncestorDir(next, fi); err != nil {
				return fail(err)
			}
		}
		if beforeOpenDirHook != nil {
			beforeOpenDirHook(next, leaf)
		}
		child, err := cur.OpenDir(name)
		if err != nil {
			return fail(err)
		}
		childInfo, err := child.Stat()
		if err != nil {
			_ = child.Close()
			return fail(err)
		}
		if err := verifyDirIdentity(next, fi, childInfo); err != nil {
			_ = child.Close()
			return fail(err)
		}
		td.chain = append(td.chain, cur)
		cur, curPath = child, next
		if leaf {
			td.info = childInfo
		}
	}
	td.Dir, td.path = cur, curPath
	return td, nil
}

const untrustedAncestorHint = "every directory above the CvkeHarness config, its secrets and exec:// helpers must be owned by you or root and not writable by group or others (shared or sticky directories such as /tmp are not allowed)"

func openTrustedFile(path, what string) (*safefs.File, *TrustedDir, error) {
	td, err := openTrustedDir(filepath.Dir(path))
	if err != nil {
		return nil, nil, describeOpenError(what, path, err)
	}
	if ownershipChecks {
		if err := checkAncestorDir(td.path, td.info); err != nil {
			_ = td.Close()
			return nil, nil, fmt.Errorf("%s %s: %w", what, path, err)
		}
	}
	f, err := td.OpenFile(filepath.Base(path))
	if err != nil {
		_ = td.Close()
		return nil, nil, describeOpenError(what, path, err)
	}
	return f, td, nil
}

func describeOpenError(what, path string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s %s does not exist: %w", what, path, err)
	case errors.Is(err, safefs.ErrSymlink):
		return fmt.Errorf("%s %s is reached through a symlink (%v); point the reference at the real path, or replace the symlink with a real file or directory you own", what, path, err)
	case errors.Is(err, safefs.ErrHardLink):
		return fmt.Errorf("%s %s has more than one hard link, so another name could change it; replace it with a fresh copy (cp %s %s.new && mv %s.new %s)", what, path, path, path, path, path)
	case errors.Is(err, safefs.ErrNotRegular):
		return fmt.Errorf("%s %s is not a regular file", what, path)
	case errors.Is(err, safefs.ErrChanged):
		return fmt.Errorf("%s %s changed while it was being opened; retry, and check nobody else can write its directories", what, path)
	default:
		return fmt.Errorf("%s %s: %w", what, path, err)
	}
}
