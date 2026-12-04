// Package safefs opens files and directories while enforcing protected-path, symlink,
// hard-link, and pseudo-filesystem checks on resolved targets.
package safefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/glebenator/cvkeharness/internal/protected"
)

var (
	ErrProtected   = errors.New("safefs: protected path")
	ErrSymlink     = errors.New("safefs: symlink refused")
	ErrNotRegular  = errors.New("safefs: not a regular file")
	ErrHardLink    = errors.New("safefs: file has multiple hard links")
	ErrInvalidPath = errors.New("safefs: invalid path")
	ErrChanged     = errors.New("safefs: path changed during resolution")
	ErrUnsupported = errors.New("safefs: unsupported on this platform")
	ErrNoGuard     = errors.New("safefs: no protected set configured")
	ErrPseudoFS    = errors.New("safefs: kernel pseudo-filesystem")
)

type protectedError struct {
	entry, detail string
}

func (e *protectedError) Error() string { return ErrProtected.Error() + ": " + e.detail }
func (e *protectedError) Unwrap() error { return ErrProtected }

func ProtectedEntry(err error) string {
	var refusal *protectedError
	if errors.As(err, &refusal) {
		return refusal.entry
	}
	return ""
}

type Options struct {
	Protected      *protected.Set
	Unguarded      bool
	RefuseSymlinks bool
}

type FS struct {
	opts  Options
	built bool
}

func New(opts Options) (*FS, error) {
	switch {
	case opts.Protected == nil && !opts.Unguarded:
		return nil, fmt.Errorf("%w: set Options.Protected (or Options.Unguarded for recovery)", ErrNoGuard)
	case opts.Protected != nil && opts.Unguarded:
		return nil, errors.New("safefs: Options.Protected and Options.Unguarded are mutually exclusive")
	}
	if opts.Protected != nil {
		set := *opts.Protected
		opts.Protected = &set
	}
	return &FS{opts: opts, built: true}, nil
}

func (fsys *FS) Guarded() bool { return fsys.built && !fsys.opts.Unguarded }

type File struct {
	*os.File
	real string
}

func (f *File) RealPath() string { return f.real }

type Dir struct {
	real  string
	guard *guard
	fsys  *FS
	mu    sync.RWMutex
	sys   dirSys
}

func (d *Dir) RealPath() string { return d.real }

func (d *Dir) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sys.close()
}

func (d *Dir) Stat() (fs.FileInfo, error) {
	if d == nil {
		return nil, os.ErrInvalid
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.sys.stat(d.real)
}

func (d *Dir) WithHandle(fn func(uintptr) error) error {
	if d == nil || fn == nil {
		return os.ErrInvalid
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	h, err := d.sys.dup(d.real)
	if err != nil {
		return err
	}
	defer d.sys.release(h)
	return fn(h)
}

func (d *Dir) ReadDir(n int) ([]fs.DirEntry, error) { return d.sys.readDir(d.real, n) }

func (d *Dir) OpenFile(name string) (*File, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	return d.openFile(name)
}

func (d *Dir) OpenDir(name string) (*Dir, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	return d.openDir(name)
}

func (d *Dir) Lstat(name string) (fs.FileInfo, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	return d.lstat(name)
}

func (d *Dir) ChildPath(name string) string { return filepath.Join(d.real, name) }

func (fsys *FS) OpenFile(p string) (*File, error) {
	if err := checkAbs(p); err != nil {
		return nil, err
	}
	g, err := fsys.newGuard()
	if err != nil {
		return nil, err
	}
	return fsys.openFile(g, p)
}

func (fsys *FS) OpenDir(p string) (*Dir, error) {
	if err := checkAbs(p); err != nil {
		return nil, err
	}
	g, err := fsys.newGuard()
	if err != nil {
		return nil, err
	}
	return fsys.openDir(g, p)
}

func (fsys *FS) Lstat(p string) (fs.FileInfo, string, error) {
	if err := checkAbs(p); err != nil {
		return nil, "", err
	}
	g, err := fsys.newGuard()
	if err != nil {
		return nil, "", err
	}
	return fsys.lstat(g, p)
}

type guard struct {
	set *protected.Set
	off bool
	ids map[fileID]string
}

const maxGlobMatches = 64

func (fsys *FS) newGuard() (*guard, error) {
	if !fsys.built {
		return nil, ErrNoGuard
	}
	if fsys.opts.Unguarded {
		return &guard{off: true}, nil
	}
	g := &guard{set: fsys.opts.Protected}
	if g.set == nil {
		return nil, ErrNoGuard
	}
	g.ids = map[fileID]string{}
	for _, entry := range g.set.List() {
		matches := []string{entry.Path}
		if entry.Pattern {
			matches, _ = filepath.Glob(entry.Path)
			if len(matches) > maxGlobMatches {
				matches = matches[:maxGlobMatches]
			}
		}
		for _, m := range matches {
			if id, ok := statID(m); ok {
				g.ids[id] = entry.Path
			}
		}
	}
	return g, nil
}

func (g *guard) checkPath(real string) error {
	if g.off {
		return nil
	}
	if reason, denied := g.set.Denied(real); denied {
		entry, _ := g.set.Contains(real)
		return &protectedError{entry: entry, detail: fmt.Sprintf("%s (%s)", real, reason)}
	}
	return nil
}

func (g *guard) checkID(id fileID, real string) error {
	if entry, ok := g.ids[id]; ok {
		return &protectedError{entry: entry, detail: fmt.Sprintf("%s matches the identity of protected entry %s", real, entry)}
	}
	return nil
}

func checkAbs(p string) error {
	if p == "" || strings.ContainsRune(p, 0) || !filepath.IsAbs(p) {
		return fmt.Errorf("%w: %q must be absolute", ErrInvalidPath, p)
	}
	if len(p) > 4096 {
		return fmt.Errorf("%w: path longer than 4096 bytes", ErrInvalidPath)
	}
	return nil
}

func validName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return fmt.Errorf("%w: %q is not a single path component", ErrInvalidPath, name)
	}
	return nil
}

func (g *guard) checkHandle(handle, real string) error {
	if handle == "" || handle == real {
		return nil
	}
	if err := g.checkPath(handle); err != nil {
		return fmt.Errorf("%w (opened as %s)", err, real)
	}
	return nil
}
