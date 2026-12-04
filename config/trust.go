// Opens trusted configuration directories and files and reports path validation failures.

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/glebenator/cvkeharness/internal/privfile"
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

type PrivateWriteError struct {
	Depth   int
	Op      string
	DirInfo fs.FileInfo
	Err     error
}

func (e *PrivateWriteError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *PrivateWriteError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

var trustedRoots []string

var beforeOpenDirHook func(path string, leaf bool)

func verifyDirIdentity(path string, want, got fs.FileInfo) error {
	if !sameFileInfo(want, got) {
		return fmt.Errorf("%s changed while it was being verified: %w", path, safefs.ErrChanged)
	}
	return nil
}

type trustedDir struct {
	mu     sync.RWMutex
	dir    *safefs.Dir
	path   string
	info   fs.FileInfo
	chain  []*safefs.Dir
	closed bool
}

func (t *trustedDir) Close() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	d := t.dir
	chain := t.chain
	t.dir = nil
	t.chain = nil
	t.mu.Unlock()

	var err error
	if d != nil {
		err = d.Close()
	}
	for i := len(chain) - 1; i >= 0; i-- {
		err = errors.Join(err, chain[i].Close())
	}
	return err
}

func (t *trustedDir) statInfo() (fs.FileInfo, error) {
	if t == nil {
		return nil, os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return nil, os.ErrClosed
	}
	return t.info, nil
}

func (t *trustedDir) childPath(name string) (string, error) {
	if t == nil {
		return "", os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return "", os.ErrClosed
	}
	return t.dir.ChildPath(name), nil
}

func (t *trustedDir) openFile(name string) (*safefs.File, error) {
	if t == nil {
		return nil, os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return nil, os.ErrClosed
	}
	return t.dir.OpenFile(name)
}

func (t *trustedDir) lstat(name string) (fs.FileInfo, error) {
	if t == nil {
		return nil, os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return nil, os.ErrClosed
	}
	return t.dir.Lstat(name)
}

func (t *trustedDir) mkdirIn(name string) error {
	if t == nil {
		return os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return os.ErrClosed
	}
	return privfile.MkdirIn(t.dir, name)
}

func (t *trustedDir) writeFileIn(name string, data []byte) error {
	if t == nil {
		return os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return os.ErrClosed
	}
	return privfile.WriteFileIn(t.dir, name, data)
}

func (t *trustedDir) createFileIn(name string, data []byte) error {
	if t == nil {
		return os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return os.ErrClosed
	}
	return privfile.CreateFileIn(t.dir, name, data)
}

func (t *trustedDir) createIn(name string) (*os.File, error) {
	if t == nil {
		return nil, os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return nil, os.ErrClosed
	}
	return privfile.CreateIn(t.dir, name)
}

func (t *trustedDir) removeIn(name string) error {
	if t == nil {
		return os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return os.ErrClosed
	}
	return privfile.RemoveIn(t.dir, name)
}

func (t *trustedDir) chmod(mode fs.FileMode) error {
	if t == nil {
		return os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return os.ErrClosed
	}
	return chmodOpenDir(t.dir, mode)
}

func (t *trustedDir) openChildDir(name string) (*trustedDir, error) {
	if t == nil {
		return nil, os.ErrInvalid
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed || t.dir == nil {
		return nil, os.ErrClosed
	}
	next := t.dir.ChildPath(name)
	fi, err := t.dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symlink: %w", next, safefs.ErrSymlink)
	}
	if !fi.IsDir() {
		return nil, taggedError{sentinel: ErrNotDirectory, msg: fmt.Sprintf("%s is not a directory", next)}
	}
	child, err := t.dir.OpenDir(name)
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
	return &trustedDir{dir: child, path: next, info: childInfo}, nil
}

func openCheckedTrustedDir(dir string) (*trustedDir, error) {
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

func openPrivateChain(home string, subdirs []string, create bool) (*trustedDir, func(), error) {
	cur, err := openCheckedTrustedDir(home)
	if err != nil {
		return nil, nil, &PrivateWriteError{Depth: 0, Op: "open", Err: err}
	}
	opened := []*trustedDir{cur}
	closeAll := func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = opened[i].Close()
		}
	}
	for i, sub := range subdirs {
		child, err := cur.openChildDir(sub)
		if create && errors.Is(err, fs.ErrNotExist) {
			if mkErr := cur.mkdirIn(sub); mkErr != nil && !errors.Is(mkErr, fs.ErrExist) {
				closeAll()
				return nil, nil, &PrivateWriteError{Depth: i + 1, Op: "create", Err: mkErr}
			}
			child, err = cur.openChildDir(sub)
		}
		if err != nil {
			closeAll()
			return nil, nil, &PrivateWriteError{Depth: i + 1, Op: "open", Err: err}
		}
		opened = append(opened, child)
		cur = child
	}
	return cur, closeAll, nil
}

func WritePrivateFileIn(home string, subdirs []string, name string, data []byte) (SecretRef, error) {
	return writePrivateFileIn(home, subdirs, name, data, false)
}

func CreatePrivateFileIn(home string, subdirs []string, name string, data []byte) (SecretRef, error) {
	return writePrivateFileIn(home, subdirs, name, data, true)
}

func writePrivateFileIn(home string, subdirs []string, name string, data []byte, exclusive bool) (SecretRef, error) {
	cur, closeAll, err := openPrivateChain(home, subdirs, true)
	if err != nil {
		return "", err
	}
	defer closeAll()
	targetPath, err := cur.childPath(name)
	if err != nil {
		return "", &PrivateWriteError{Depth: len(subdirs), Op: "ref", Err: err}
	}
	ref, err := formatFileRef(targetPath)
	if err != nil {
		return "", &PrivateWriteError{Depth: len(subdirs), Op: "ref", Err: err}
	}
	write := cur.writeFileIn
	if exclusive {
		write = cur.createFileIn
	}
	if err := write(name, data); err != nil {
		fi, _ := cur.statInfo()
		return "", &PrivateWriteError{Depth: len(subdirs), Op: "write", DirInfo: fi, Err: err}
	}
	return ref, nil
}

func RemovePrivateFileIn(home string, subdirs []string, name string) error {
	cur, closeAll, err := openPrivateChain(home, subdirs, false)
	if err != nil {
		return err
	}
	defer closeAll()
	if err := cur.removeIn(name); err != nil {
		return &PrivateWriteError{Depth: len(subdirs), Op: "remove", Err: err}
	}
	return nil
}

func coveredByTrustedRoot(p string) bool {
	for _, root := range trustedRoots {
		if p == root || strings.HasPrefix(root, strings.TrimSuffix(p, string(filepath.Separator))+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func openTrustedDir(dir string) (*trustedDir, error) {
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
	td := &trustedDir{}
	fail := func(err error) (*trustedDir, error) {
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
	td.dir, td.path = cur, curPath
	return td, nil
}

const untrustedAncestorHint = "every directory above the CvkeHarness config, its secrets and exec:// helpers must be owned by you or root and not writable by group or others (shared or sticky directories such as /tmp are not allowed)"

func openTrustedFile(path, what string) (*safefs.File, *trustedDir, error) {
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
	f, err := td.openFile(filepath.Base(path))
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
