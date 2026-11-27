//go:build linux || darwin

// Implements Unix file-descriptor-relative reads, writes, locks, renames, and metadata checks.

package recovery

import (
	"crypto/rand"
	"encoding/hex"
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

var dirs = func() *safefs.FS {
	fsys, err := safefs.New(safefs.Options{Unguarded: true, RefuseSymlinks: true})
	if err != nil {
		panic(err)
	}
	return fsys
}()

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

func fingerprintFile(f *os.File, max int64) (Fingerprint, []byte, error) {
	i, err := f.Stat()
	if err != nil {
		return Fingerprint{}, nil, err
	}
	s := i.Sys().(*syscall.Stat_t)
	if !i.Mode().IsRegular() || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || s.Nlink != 1 {
		return Fingerprint{}, nil, fmt.Errorf("only regular files with one link and no special mode bits are supported")
	}
	if err := checkExtendedMetadata(int(f.Fd())); err != nil {
		return Fingerprint{}, nil, err
	}
	if i.Size() > max {
		return Fingerprint{}, nil, fmt.Errorf("%w: file exceeds %d-byte limit", errFileGrew, max)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return Fingerprint{}, nil, err
	}
	if int64(len(b)) > max {
		return Fingerprint{}, nil, fmt.Errorf("%w: file grew beyond limit", errFileGrew)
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
	return lockDirectoryEntry(dir, "executor.lock")
}

func lockDirectoryEntry(dir *safefs.Dir, name string) (func(), error) {
	fd, err := unix.Openat(dirFD(dir), name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("another recovery operation is active: %w", err)
	}
	return func() { unix.Flock(fd, unix.LOCK_UN); unix.Close(fd) }, nil
}

var unlinkAt = unix.Unlinkat

func writeAt(dir *safefs.Dir, name string, b []byte, fp Fingerprint) (err error) {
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
			if uerr := unlinkAt(dfd, name, 0); uerr != nil && !errors.Is(uerr, unix.ENOENT) {
				err = errors.Join(err, fmt.Errorf("remove partial file %s (remove it by hand): %w", name, uerr))
			}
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
	if filepath.Base(name) != name || name == "." || name == ".." {
		return nil, fmt.Errorf("invalid private directory name")
	}
	created := false
	if create {
		err := unix.Mkdirat(dirFD(parent), name, 0700)
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, err
		}
		created = err == nil
	}
	d, err := parent.OpenDir(name)
	if err != nil {
		return nil, err
	}
	if err = privateOwned(d); err != nil {
		d.Close()
		return nil, err
	}
	if created {
		if err = parent.File().Sync(); err != nil {
			d.Close()
			return nil, err
		}
	}
	return d, nil
}

func privateOwned(d *safefs.Dir) error {
	i, err := d.File().Stat()
	if err != nil {
		return err
	}
	s := i.Sys().(*syscall.Stat_t)
	if i.Mode().Perm() != 0700 || int(s.Uid) != os.Geteuid() {
		return fmt.Errorf("recovery private directory %s must be owned by the executor with mode 0700", d.RealPath())
	}
	return nil
}

func secureParent(d *safefs.Dir) error {
	i, err := d.File().Stat()
	if err != nil {
		return err
	}
	s := i.Sys().(*syscall.Stat_t)
	if i.Mode().Perm()&0022 != 0 || int(s.Uid) != os.Geteuid() {
		return fmt.Errorf("state directory %s must be owned by the executor and not group/other-writable", d.RealPath())
	}
	return nil
}

func openPrivateDirectory(path string) (*safefs.Dir, error) {
	d, err := openDirectory(path)
	if err != nil {
		return nil, err
	}
	if err = privateOwned(d); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func privateRunTemp(private string) (string, func(), error) {
	root, err := openPrivateDirectory(private)
	if err != nil {
		return "", nil, err
	}
	defer root.Close()
	tmp, err := childPrivateDirectory(root, "tmp", true)
	if err != nil {
		return "", nil, err
	}
	defer tmp.Close()
	random := make([]byte, 8)
	if _, err = rand.Read(random); err != nil {
		return "", nil, err
	}
	name := "run-" + hex.EncodeToString(random)
	run, err := childPrivateDirectory(tmp, name, true)
	if err != nil {
		return "", nil, err
	}
	run.Close()
	parent := tmp.RealPath()
	cleanup := func() {
		if r, err := os.OpenRoot(parent); err == nil {
			_ = r.RemoveAll(name)
			r.Close()
		}
	}
	return filepath.Join(parent, name), cleanup, nil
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

type fileKey struct{ dev, ino uint64 }

func keyOfInfo(fi os.FileInfo) fileKey {
	s := fi.Sys().(*syscall.Stat_t)
	return fileKey{uint64(s.Dev), uint64(s.Ino)}
}

func ownerOf(fi os.FileInfo) (uint32, bool) {
	s, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return s.Uid, true
}

func keyOfStat(s *unix.Stat_t) fileKey { return fileKey{uint64(s.Dev), uint64(s.Ino)} }

const maxAncestors = 2048

func ancestorIDs(d *safefs.Dir) ([]fileKey, error) {
	fd, err := unix.Dup(dirFD(d))
	if err != nil {
		return nil, err
	}
	var out []fileKey
	seen := map[fileKey]bool{}
	for range maxAncestors {
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			return nil, err
		}
		key := keyOfStat(&st)
		if seen[key] {
			unix.Close(fd)
			return out, nil
		}
		seen[key] = true
		out = append(out, key)
		parent, err := unix.Openat(fd, "..", ancestorOpenFlags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("verify directory location: %w", err)
		}
		fd = parent
	}
	unix.Close(fd)
	return nil, fmt.Errorf("directory nesting exceeds %d levels", maxAncestors)
}

func handleRealPath(d *safefs.Dir) string { return kernelPath(dirFD(d)) }
