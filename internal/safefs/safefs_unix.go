//go:build linux || darwin

package safefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const maxSymlinks = 40

type fileID struct{ dev, ino uint64 }

func idOf(st *unix.Stat_t) fileID { return fileID{uint64(st.Dev), uint64(st.Ino)} }

func statID(p string) (fileID, bool) {
	var st unix.Stat_t
	if unix.Stat(p, &st) != nil {
		return fileID{}, false
	}
	return idOf(&st), true
}

// dirSys owns a directory descriptor opened O_RDONLY so it can be listed.
type dirSys struct {
	fd   int
	file *os.File
}

func (s dirSys) close() error { return s.file.Close() }

// File returns the open directory (O_RDONLY|O_DIRECTORY) behind d, for
// callers that own a descriptor-relative write discipline of their own (the
// recovery engine: openat/renameat/unlinkat/fsync/flock and Btrfs ioctls
// relative to a directory this walk resolved). It shares d's descriptor:
// close d, not the returned file. Reads should keep going through d so the
// type and pseudo-filesystem checks apply.
func (d *Dir) File() *os.File { return d.sys.file }

func (s dirSys) readDir(_ string, n int) ([]fs.DirEntry, error) { return s.file.ReadDir(n) }

// walker holds the directory reached so far and its real path components.
// fd is opened with searchFlags (O_PATH on Linux, so directories that are
// searchable but not listable can still be traversed).
type walker struct {
	guard *guard
	fd    int
	parts []string
}

func (w *walker) real(name string) string {
	return "/" + path.Join(append(append([]string(nil), w.parts...), name)...)
}

func (w *walker) close() {
	if w.fd >= 0 {
		unix.Close(w.fd)
		w.fd = -1
	}
}

func (w *walker) reset() error {
	w.close()
	fd, err := unix.Open("/", searchFlags|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	w.fd, w.parts = fd, nil
	return nil
}

// down descends into the directory name, which st describes (lstat). The
// opened descriptor must be the very directory that was examined.
func (w *walker) down(name string, st *unix.Stat_t) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%s: %w", w.real(name), unix.ENOTDIR)
	}
	fd, err := openSame(w.fd, name, searchFlags|unix.O_DIRECTORY, st)
	if err != nil {
		return fmt.Errorf("%s: %w", w.real(name), err)
	}
	if err := w.guard.checkID(idOf(st), w.real(name)); err != nil {
		unix.Close(fd)
		return err
	}
	w.close()
	w.fd, w.parts = fd, append(w.parts, name)
	return nil
}

// up moves to the real parent by re-descending from the root, so ".." is
// interpreted against the directories actually traversed.
func (w *walker) up() error {
	if len(w.parts) == 0 {
		return nil
	}
	parts := w.parts[:len(w.parts)-1]
	if err := w.reset(); err != nil {
		return err
	}
	for _, name := range parts {
		var st unix.Stat_t
		if err := unix.Fstatat(w.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return fmt.Errorf("%s: %w", w.real(name), err)
		}
		if err := w.down(name, &st); err != nil {
			return err
		}
	}
	return nil
}

// openSame opens name under dirfd without following a symlink and verifies
// the result is the object st described, so a swap between the lstat and the
// open is detected rather than followed.
func openSame(dirfd int, name string, flags int, st *unix.Stat_t) (int, error) {
	fd, err := unix.Openat(dirfd, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, ErrChanged
		}
		return -1, err
	}
	var now unix.Stat_t
	if err := unix.Fstat(fd, &now); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if idOf(&now) != idOf(st) || now.Mode&unix.S_IFMT != st.Mode&unix.S_IFMT {
		unix.Close(fd)
		return -1, ErrChanged
	}
	*st = now
	return fd, nil
}

// walk resolves p. It returns the walker positioned at the real parent, the
// final component (empty when p resolves to the walker's directory itself)
// and that component's lstat. Symlinks are resolved by readlinkat and their
// target re-walked component by component; the final component is resolved
// only when followFinal is set.
func (fsys *FS) walk(g *guard, p string, followFinal bool) (*walker, string, unix.Stat_t, error) {
	w := &walker{guard: g, fd: -1}
	var st unix.Stat_t
	fail := func(err error) (*walker, string, unix.Stat_t, error) {
		w.close()
		return nil, "", st, err
	}
	if err := w.reset(); err != nil {
		return fail(err)
	}
	pending := split(p)
	hops := 0
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case ".":
			continue
		case "..":
			if err := w.up(); err != nil {
				return fail(err)
			}
			continue
		}
		if err := unix.Fstatat(w.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return fail(&fs.PathError{Op: "lstat", Path: w.real(name), Err: err})
		}
		last := len(pending) == 0
		if st.Mode&unix.S_IFMT == unix.S_IFLNK && (!last || followFinal) {
			if fsys.opts.RefuseSymlinks {
				return fail(fmt.Errorf("%w: %s", ErrSymlink, w.real(name)))
			}
			if hops++; hops > maxSymlinks {
				return fail(&fs.PathError{Op: "resolve", Path: p, Err: unix.ELOOP})
			}
			target, err := readlinkat(w.fd, name)
			if err != nil {
				return fail(&fs.PathError{Op: "readlink", Path: w.real(name), Err: err})
			}
			if strings.HasPrefix(target, "/") {
				if err := w.reset(); err != nil {
					return fail(err)
				}
			}
			pending = append(split(target), pending...)
			continue
		}
		if last {
			return w, name, st, nil
		}
		if err := w.down(name, &st); err != nil {
			return fail(err)
		}
	}
	if err := unix.Fstat(w.fd, &st); err != nil {
		return fail(err)
	}
	return w, "", st, nil
}

func (fsys *FS) openFile(g *guard, p string) (*File, error) {
	w, name, st, err := fsys.walk(g, p, true)
	if err != nil {
		return nil, err
	}
	defer w.close()
	if name == "" {
		return nil, fmt.Errorf("%w: %s is a directory", ErrNotRegular, w.real(""))
	}
	return openRegular(g, w.fd, name, w.real(name), &st)
}

func (fsys *FS) openDir(g *guard, p string) (*Dir, error) {
	w, name, st, err := fsys.walk(g, p, true)
	if err != nil {
		return nil, err
	}
	defer w.close()
	if name == "" {
		name = "."
	}
	return fsys.openDirAt(g, w.fd, name, w.real(name), &st)
}

func (fsys *FS) lstat(g *guard, p string) (fs.FileInfo, string, error) {
	w, name, st, err := fsys.walk(g, p, false)
	if err != nil {
		return nil, "", err
	}
	defer w.close()
	real := w.real(name)
	if err := g.checkPath(real); err != nil {
		return nil, "", err
	}
	if err := g.checkID(idOf(&st), real); err != nil {
		return nil, "", err
	}
	if name == "" {
		name = path.Base(real)
	}
	return statInfo(name, &st), real, nil
}

// openRegular opens a file only after its lstat shows a single-link regular
// file outside any kernel pseudo-filesystem, so devices, FIFOs and procfs or
// sysfs files are never opened (opening or reading one can block or have
// side effects). The descriptor is re-checked after the open: type, link
// count, filesystem (a mount point below the parent), identity and the
// kernel's own path for it.
func openRegular(g *guard, dirfd int, name, real string, st *unix.Stat_t) (*File, error) {
	if err := g.checkPath(real); err != nil {
		return nil, err
	}
	if err := regularOnly(real, st); err != nil {
		return nil, err
	}
	if err := checkFS(dirfd, real); err != nil {
		return nil, err
	}
	fd, err := openSame(dirfd, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY, st)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: real, Err: err}
	}
	if err := checkOpened(g, fd, real, st, regularOnly); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &File{File: os.NewFile(uintptr(fd), real), real: real}, nil
}

// checkOpened re-validates an open descriptor: kind (when kind is set),
// filesystem type, identity against the protected entries, and the deny list
// applied to the path the kernel reports for the descriptor.
func checkOpened(g *guard, fd int, real string, st *unix.Stat_t, kind func(string, *unix.Stat_t) error) error {
	if kind != nil {
		if err := kind(real, st); err != nil {
			return err
		}
	}
	if err := checkFS(fd, real); err != nil {
		return err
	}
	if err := g.checkID(idOf(st), real); err != nil {
		return err
	}
	if g.off {
		return nil
	}
	handle, _ := handlePath(fd)
	return g.checkHandle(handle, real)
}

// checkFS refuses a descriptor (or a directory whose children are about to
// be opened) that lives on a kernel pseudo-filesystem.
func checkFS(fd int, real string) error {
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return &fs.PathError{Op: "statfs", Path: real, Err: err}
	}
	if name, pseudo := pseudoFS(&sfs); pseudo {
		return fmt.Errorf("%w: %s is on %s", ErrPseudoFS, real, name)
	}
	return nil
}

func regularOnly(real string, st *unix.Stat_t) error {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
	case unix.S_IFLNK:
		return fmt.Errorf("%w: %s", ErrSymlink, real)
	default:
		return fmt.Errorf("%w: %s is a %s", ErrNotRegular, real, kindName(st))
	}
	if st.Nlink > 1 {
		return fmt.Errorf("%w: %s has %d links", ErrHardLink, real, st.Nlink)
	}
	return nil
}

func (fsys *FS) openDirAt(g *guard, dirfd int, name, real string, st *unix.Stat_t) (*Dir, error) {
	if real == "/." {
		real = "/"
	}
	real = path.Clean(real)
	if err := g.checkPath(real); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, real)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, &fs.PathError{Op: "opendir", Path: real, Err: unix.ENOTDIR}
	}
	if err := checkFS(dirfd, real); err != nil {
		return nil, err
	}
	fd, err := openSame(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY, st)
	if err != nil {
		return nil, &fs.PathError{Op: "opendir", Path: real, Err: err}
	}
	if err := checkOpened(g, fd, real, st, nil); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &Dir{real: real, guard: g, fsys: fsys, sys: dirSys{fd: fd, file: os.NewFile(uintptr(fd), real)}}, nil
}

func (d *Dir) childStat(name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(d.sys.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, &fs.PathError{Op: "lstat", Path: d.ChildPath(name), Err: err}
	}
	return st, nil
}

func (d *Dir) openFile(name string) (*File, error) {
	st, err := d.childStat(name)
	if err != nil {
		return nil, err
	}
	return openRegular(d.guard, d.sys.fd, name, d.ChildPath(name), &st)
}

func (d *Dir) openDir(name string) (*Dir, error) {
	st, err := d.childStat(name)
	if err != nil {
		return nil, err
	}
	return d.fsys.openDirAt(d.guard, d.sys.fd, name, d.ChildPath(name), &st)
}

func (d *Dir) lstat(name string) (fs.FileInfo, error) {
	st, err := d.childStat(name)
	if err != nil {
		return nil, err
	}
	real := d.ChildPath(name)
	if err := d.guard.checkPath(real); err != nil {
		return nil, err
	}
	if err := d.guard.checkID(idOf(&st), real); err != nil {
		return nil, err
	}
	return statInfo(name, &st), nil
}

func readlinkat(dirfd int, name string) (string, error) {
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(dirfd, name, buf)
	if err != nil {
		return "", err
	}
	if n >= len(buf) || n == 0 {
		return "", fmt.Errorf("%w: unusable symlink target", ErrInvalidPath)
	}
	return string(buf[:n]), nil
}

func split(p string) []string {
	var out []string
	for _, c := range strings.Split(p, "/") {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

func kindName(st *unix.Stat_t) string {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return "directory"
	case unix.S_IFCHR:
		return "character device"
	case unix.S_IFBLK:
		return "block device"
	case unix.S_IFIFO:
		return "FIFO"
	case unix.S_IFSOCK:
		return "socket"
	default:
		return "special file"
	}
}

// statInfo adapts an lstat result to fs.FileInfo the way package os does.
func statInfo(name string, st *unix.Stat_t) fs.FileInfo {
	mode := fs.FileMode(st.Mode & 0o777)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	}
	if st.Mode&unix.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if st.Mode&unix.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if st.Mode&unix.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	copied := *st
	return fileInfo{name: name, size: st.Size, mode: mode, mtime: mtime(st), sys: &copied}
}

type fileInfo struct {
	name  string
	size  int64
	mode  fs.FileMode
	mtime time.Time
	sys   *unix.Stat_t
}

func (i fileInfo) Name() string       { return i.name }
func (i fileInfo) Size() int64        { return i.size }
func (i fileInfo) Mode() fs.FileMode  { return i.mode }
func (i fileInfo) ModTime() time.Time { return i.mtime }
func (i fileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i fileInfo) Sys() any           { return i.sys }

func mtime(st *unix.Stat_t) time.Time { return time.Unix(st.Mtim.Unix()) }
