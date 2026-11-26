// Package safefs opens files and directories without ever following a
// symlink it did not resolve and re-check itself, and enforces the protected
// path / credential deny list on the real path of what is actually opened.
//
// Plan sections 2.5 (typed read tools reuse the recovery O_NOFOLLOW walk) and
// 2.2 (protected set). The walk is the v1 recovery/files_unix.go descent,
// generalized:
//
//   - Unix: every component is examined with fstatat(AT_SYMLINK_NOFOLLOW)
//     relative to a held directory descriptor and opened with openat
//     (O_NOFOLLOW). A symlink is never traversed by the kernel; safefs reads
//     it with readlinkat and splices the target into the remaining path, so
//     the real path it tracks is exactly the chain of directories it holds.
//     Swapping a component for a symlink between the check and the open
//     makes openat fail (O_NOFOLLOW) or the identity re-check fail, so the
//     race is closed by construction rather than by re-checking a path.
//   - Windows: safe by refusal. Any reparse point (symlink, junction, mount
//     point) on the path is refused, ancestors are held open without
//     FILE_SHARE_DELETE so they cannot be renamed or replaced during the
//     walk, and device names and alternate data streams are rejected.
//
// The deny list is checked three ways: by name on the real path the walk
// tracked, by name on the path the kernel reports for the opened descriptor
// (Linux /proc/self/fd, Darwin F_GETPATH, Windows GetFinalPathNameByHandle,
// which turns an NTFS 8.3 short name back into its long form), and by
// identity (device and inode, or volume and file index) against every
// existing protected entry, so a case-variant or short-name spelling, a bind
// mount or a renamed protected directory is still refused. Regular files
// with more than one hard link are refused because their other names cannot
// be checked (v1 recovery applied the same rule).
//
// Kernel pseudo-filesystems (procfs, sysfs, debugfs, tracefs, securityfs,
// cgroupfs, ...) are refused by filesystem type at the descriptor boundary:
// their files report as single-link regular files, but reading one can
// block (/proc/kmsg) or expose process state (/proc/*/environ).
//
// An FS always applies a deny list. New refuses a nil Protected set; the
// only way to turn the checks off is the explicitly named Unguarded option,
// meant for the recovery engine, which enforces its own target rules.
//
// Out of scope: a protected file whose contents were copied elsewhere, and
// files reached through a mount the operator created on purpose.
package safefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/glebenator/cvkeharness/internal/protected"
)

var (
	// ErrProtected reports that the real path, or the identity, of the target
	// is in the protected set or is a credential target.
	ErrProtected = errors.New("safefs: protected path")
	// ErrSymlink reports a symlink where none may be followed: a child of a
	// Dir, any component under Options.RefuseSymlinks, or any reparse point
	// on Windows.
	ErrSymlink = errors.New("safefs: symlink refused")
	// ErrNotRegular reports a directory, device, FIFO or socket where a
	// regular file was required.
	ErrNotRegular = errors.New("safefs: not a regular file")
	// ErrHardLink reports a regular file with more than one link.
	ErrHardLink = errors.New("safefs: file has multiple hard links")
	// ErrInvalidPath reports a relative, malformed or unsupported path.
	ErrInvalidPath = errors.New("safefs: invalid path")
	// ErrChanged reports that a component changed while it was being opened.
	ErrChanged = errors.New("safefs: path changed during resolution")
	// ErrUnsupported reports a platform without a safe implementation.
	ErrUnsupported = errors.New("safefs: unsupported on this platform")
	// ErrNoGuard reports an FS without a deny list: New was given neither
	// Protected nor Unguarded, or the FS was not built by New.
	ErrNoGuard = errors.New("safefs: no protected set configured")
	// ErrPseudoFS reports a file or directory on a kernel pseudo-filesystem
	// (procfs, sysfs, debugfs, tracefs, securityfs, cgroupfs, devfs, ...).
	ErrPseudoFS = errors.New("safefs: kernel pseudo-filesystem")
)

type protectedError struct {
	entry, detail string
}

func (e *protectedError) Error() string { return ErrProtected.Error() + ": " + e.detail }
func (e *protectedError) Unwrap() error { return ErrProtected }

// ProtectedEntry returns the configured entry that caused a refusal, when
// one matched. It never returns the resolved descendant or glob match.
func ProtectedEntry(err error) string {
	var refusal *protectedError
	if errors.As(err, &refusal) {
		return refusal.entry
	}
	return ""
}

// Options configures an FS. Exactly one of Protected and Unguarded must be
// set.
type Options struct {
	// Protected is the deny list applied after resolution. It is required
	// unless Unguarded is set.
	Protected *protected.Set
	// Unguarded explicitly disables the deny list (name, handle-path and
	// identity checks). It exists for callers such as the S2-01 recovery
	// engine that enforce their own target rules, never for tools that read
	// on the model's behalf. Type checks (regular file, single link, no
	// pseudo-filesystem) still apply.
	Unguarded bool
	// RefuseSymlinks rejects every symlink on the path instead of resolving
	// it (the v1 recovery behaviour).
	RefuseSymlinks bool
}

// FS opens paths safely. It is immutable and safe for concurrent use. The
// zero FS refuses every operation with ErrNoGuard; build one with New.
type FS struct {
	opts  Options
	built bool
}

// New returns an FS. It fails with ErrNoGuard when opts has no Protected set
// and does not say Unguarded, so a forgotten set can never silently mean "no
// protection".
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

// Guarded reports whether fsys applies a deny list.
func (fsys *FS) Guarded() bool { return fsys.built && !fsys.opts.Unguarded }

// File is a regular file opened for reading.
type File struct {
	*os.File
	real string
}

// RealPath is the resolved path of the file that is actually open.
func (f *File) RealPath() string { return f.real }

// Dir is an open directory. Children are opened relative to it and are never
// reached through a symlink. A child Dir is only valid while its parent is
// open (Windows holds the ancestors to pin them); close children first.
type Dir struct {
	real  string
	guard *guard
	fsys  *FS
	sys   dirSys
}

// RealPath is the resolved path of the directory.
func (d *Dir) RealPath() string { return d.real }

// Close releases the directory.
func (d *Dir) Close() error { return d.sys.close() }

// ReadDir reads directory entries like os.File.ReadDir. Entries are not
// filtered; opening one applies the deny list.
func (d *Dir) ReadDir(n int) ([]fs.DirEntry, error) { return d.sys.readDir(d.real, n) }

// OpenFile opens the regular file name inside d. name must be a single path
// component; a symlink is refused with ErrSymlink.
func (d *Dir) OpenFile(name string) (*File, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	return d.openFile(name)
}

// OpenDir opens the subdirectory name inside d without following symlinks.
func (d *Dir) OpenDir(name string) (*Dir, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	return d.openDir(name)
}

// Lstat describes name inside d without following it.
func (d *Dir) Lstat(name string) (fs.FileInfo, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	return d.lstat(name)
}

// ChildPath is the real path name would have inside d.
func (d *Dir) ChildPath(name string) string { return filepath.Join(d.real, name) }

// OpenFile opens the regular file at the absolute path p for reading,
// resolving symlinks itself and applying the deny list to the result.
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

// OpenDir opens the directory at the absolute path p.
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

// Lstat describes the absolute path p without following its final
// component; symlinks in earlier components are resolved and checked.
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

// guard is a per-operation snapshot of the deny list: the set itself plus
// the identities of every protected entry that exists right now. off is set
// only for an FS built with Options.Unguarded.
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

// checkHandle applies the name rules to the path the OS reports for an open
// handle. It catches spellings the walked path does not show (an NTFS short
// name, a case variant). An unavailable handle path ("") adds nothing
// beyond the walked-path check, which has already run.
func (g *guard) checkHandle(handle, real string) error {
	if handle == "" || handle == real {
		return nil
	}
	if err := g.checkPath(handle); err != nil {
		return fmt.Errorf("%w (opened as %s)", err, real)
	}
	return nil
}
