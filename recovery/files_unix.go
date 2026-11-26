//go:build linux || darwin

package recovery

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/glebenator/cvkeharness/internal/safefs"
	"golang.org/x/sys/unix"
)

// dirs is the descriptor walk every recovery path goes through: internal/
// safefs, configured to refuse every symlink on the path (the v1 recovery
// rule) and to apply no deny list of its own. Recovery legitimately rewrites
// operator-scoped system files such as /etc/nginx and keeps its private
// assets inside the protected state directory, so the general protected set
// (which covers ~/.cvkeharness and parts of /etc) cannot be the guard here.
// Its target rules are the engine's own: Engine.checkPath (operator roots,
// identity files, credential directories, the state directory, the running
// executable), checkServiceScope and the snapshot checks, enforced on every
// prepare and again before apply. safefs still enforces regular files with
// one link and refuses kernel pseudo-filesystems.
var dirs = func() *safefs.FS {
	fsys, err := safefs.New(safefs.Options{Unguarded: true, RefuseSymlinks: true})
	if err != nil {
		panic(err)
	}
	return fsys
}()

// openDirectory opens path through the descriptor walk. Holding the
// resulting directory prevents a swapped symlink redirecting a later
// open/rename; parent identity is also bound into the plan.
func openDirectory(path string) (*safefs.Dir, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("expected clean absolute directory")
	}
	d, err := dirs.OpenDir(path)
	if err != nil {
		return nil, fmt.Errorf("open directory without symlinks: %w", err)
	}
	return d, nil
}

func parentFor(path string) (*safefs.Dir, error) { return openDirectory(filepath.Dir(path)) }

// osFile is the directory's descriptor for descriptor-relative mutation.
func osFile(d *safefs.Dir) *os.File { return d.File() }

func dirFD(d *safefs.Dir) int { return int(d.File().Fd()) }

func dirIdentity(dir *safefs.Dir) (uint64, uint64, error) {
	i, e := dir.File().Stat()
	if e != nil {
		return 0, 0, e
	}
	s := i.Sys().(*syscall.Stat_t)
	return uint64(s.Dev), uint64(s.Ino), nil
}

// readRegular fingerprints and reads name inside parent. A missing file is
// reported as a zero Fingerprint (Exists false).
func readRegular(parent *safefs.Dir, name string, max int64) (Fingerprint, []byte, error) {
	f, err := parent.OpenFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return Fingerprint{}, nil, nil
	}
	if err != nil {
		return Fingerprint{}, nil, err
	}
	defer f.Close()
	return fingerprintFile(f.File, max)
}

// fingerprintFile reads an opened regular file with the metadata boundary
// this backend can restore: one link, no special mode bits, no extended
// attributes or ACLs, bounded size, unchanged while read.
func fingerprintFile(f *os.File, max int64) (Fingerprint, []byte, error) {
	i, err := f.Stat()
	if err != nil {
		return Fingerprint{}, nil, err
	}
	s := i.Sys().(*syscall.Stat_t)
	if !i.Mode().IsRegular() || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || s.Nlink != 1 {
		return Fingerprint{}, nil, fmt.Errorf("only regular files with one link and no special mode bits are supported")
	}
	// ACLs on supported Linux filesystems are represented as xattrs; macOS ACL
	// support is checked separately because it is not an xattr there.
	if err := checkExtendedMetadata(int(f.Fd())); err != nil {
		return Fingerprint{}, nil, err
	}
	if i.Size() > max {
		return Fingerprint{}, nil, fmt.Errorf("file exceeds %d-byte limit", max)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return Fingerprint{}, nil, err
	}
	if int64(len(b)) > max {
		return Fingerprint{}, nil, fmt.Errorf("file grew beyond limit")
	}
	after, err := f.Stat()
	if err != nil {
		return Fingerprint{}, nil, err
	}
	if i.Size() != after.Size() || !i.ModTime().Equal(after.ModTime()) {
		return Fingerprint{}, nil, fmt.Errorf("file changed while reading")
	}
	return Fingerprint{Exists: true, SHA256: sum(b), Bytes: int64(len(b)), Mode: uint32(i.Mode().Perm()), UID: s.Uid, GID: s.Gid, Device: uint64(s.Dev), Inode: uint64(s.Ino), ModifiedNS: i.ModTime().UnixNano()}, b, nil
}

func lockDirectory(dir *safefs.Dir) (func(), error) {
	fd, err := unix.Openat(dirFD(dir), "executor.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("another recovery operation is active: %w", err)
	}
	return func() { unix.Flock(fd, unix.LOCK_UN); unix.Close(fd) }, nil
}

func writeAt(dir *safefs.Dir, name string, b []byte, fp Fingerprint) error {
	dfd := dirFD(dir)
	fd, err := unix.Openat(dfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	ok := false
	defer func() {
		f.Close()
		if !ok {
			unix.Unlinkat(dfd, name, 0)
		}
	}()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if fp.Exists {
		i, e := f.Stat()
		if e != nil {
			return e
		}
		s := i.Sys().(*syscall.Stat_t)
		if s.Uid != fp.UID || s.Gid != fp.GID {
			if err = f.Chown(int(fp.UID), int(fp.GID)); err != nil {
				return err
			}
		}
		if err = f.Chmod(os.FileMode(fp.Mode)); err != nil {
			return err
		}
		if fp.ModifiedNS != 0 {
			t := time.Unix(0, fp.ModifiedNS)
			times := []unix.Timeval{unix.NsecToTimeval(t.UnixNano()), unix.NsecToTimeval(t.UnixNano())}
			if err = unix.Futimes(fd, times); err != nil {
				return err
			}
		}
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	ok = true
	return dir.File().Sync()
}

func renameAt(dir *safefs.Dir, old, new string) error {
	if err := unix.Renameat(dirFD(dir), old, dirFD(dir), new); err != nil {
		return err
	}
	return dir.File().Sync()
}

func childPrivateDirectory(parent *safefs.Dir, name string, create bool) (*safefs.Dir, error) {
	if filepath.Base(name) != name {
		return nil, fmt.Errorf("invalid private directory name")
	}
	if create {
		if err := unix.Mkdirat(dirFD(parent), name, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, err
		}
	}
	d, err := parent.OpenDir(name)
	if err != nil {
		return nil, err
	}
	i, err := d.File().Stat()
	if err != nil {
		d.Close()
		return nil, err
	}
	s := i.Sys().(*syscall.Stat_t)
	if i.Mode().Perm() != 0700 || int(s.Uid) != os.Geteuid() {
		d.Close()
		return nil, fmt.Errorf("quarantine directory is not private")
	}
	if create {
		if err = parent.File().Sync(); err != nil {
			d.Close()
			return nil, err
		}
	}
	return d, nil
}

func moveAt(from *safefs.Dir, old string, to *safefs.Dir, name string) error {
	if err := unix.Renameat(dirFD(from), old, dirFD(to), name); err != nil {
		return err
	}
	if err := from.File().Sync(); err != nil {
		return err
	}
	return to.File().Sync()
}

func removeAt(dir *safefs.Dir, name string) error {
	if err := unix.Unlinkat(dirFD(dir), name, 0); err != nil {
		return err
	}
	return dir.File().Sync()
}

func privateDirectory(path string) (*safefs.Dir, error) {
	// New recovery trees are created underneath an already secured state parent.
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	d, err := openDirectory(path)
	if err != nil {
		return nil, err
	}
	i, err := d.File().Stat()
	if err != nil {
		d.Close()
		return nil, err
	}
	s := i.Sys().(*syscall.Stat_t)
	if i.Mode().Perm() != 0700 || int(s.Uid) != os.Geteuid() {
		d.Close()
		return nil, fmt.Errorf("recovery directory must be owned by executor and mode 0700")
	}
	return d, nil
}
