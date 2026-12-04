//go:build unix

// Opens owner-only files and directories and checks Unix ownership and permissions.

package privfile

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

func Open(path string, flags int) (*os.File, error) {
	return openAt(unix.AT_FDCWD, path, path, flags)
}

func CreateIn(dir *safefs.Dir, name string) (*os.File, error) {
	path := entryPath(dir, name)
	if dir == nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrInvalid}
	}
	if err := checkEntryName(name); err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var file *os.File
	var cbErr error
	if err := dir.WithHandle(func(fd uintptr) error {
		file, cbErr = openAt(int(fd), name, path, CreateNew)
		return nil
	}); err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return file, cbErr
}

func RemoveIn(dir *safefs.Dir, name string) error {
	path := entryPath(dir, name)
	if dir == nil {
		return &os.PathError{Op: "remove", Path: path, Err: os.ErrInvalid}
	}
	if err := checkEntryName(name); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	var cbErr error
	if err := dir.WithHandle(func(fd uintptr) error {
		cbErr = unlinkAt(int(fd), name, path)
		return nil
	}); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	return cbErr
}

func WriteFileIn(dir *safefs.Dir, name string, data []byte) error {
	path := entryPath(dir, name)
	if dir == nil {
		return &os.PathError{Op: "write private file", Path: path, Err: os.ErrInvalid}
	}
	if err := checkEntryName(name); err != nil {
		return &os.PathError{Op: "write private file", Path: path, Err: err}
	}
	var cbErr error
	if err := dir.WithHandle(func(fd uintptr) error {
		if err := validateParentFD(int(fd), dir.RealPath()); err != nil {
			cbErr = err
			return nil
		}
		parent := &parentDir{fd: int(fd), path: dir.RealPath()}
		cbErr = writeInParent(parent, name, data)
		return nil
	}); err != nil {
		return &os.PathError{Op: "write private file", Path: path, Err: err}
	}
	return cbErr
}

func MkdirIn(dir *safefs.Dir, name string) error {
	path := entryPath(dir, name)
	if dir == nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: os.ErrInvalid}
	}
	if err := checkEntryName(name); err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	var cbErr error
	if err := dir.WithHandle(func(fd uintptr) error {
		if err := unix.Mkdirat(int(fd), name, 0o700); err != nil {
			cbErr = &os.PathError{Op: "mkdir", Path: path, Err: err}
		}
		return nil
	}); err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return cbErr
}

func checkFileName(string) error { return nil }

func openAt(dirfd int, name, path string, flags int) (*os.File, error) {
	fd, err := unix.Openat(dirfd, name, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err == nil && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o777 != 0o600 || st.Uid != uint32(os.Geteuid())) {
		err = errors.New("expected an owner-owned regular file with mode 0600")
	}
	if err == nil {
		err = checkPrivateACL(uintptr(fd))
	}
	if err == nil {
		err = unix.SetNonblock(fd, false)
	}
	if err != nil {
		unix.Close(fd)
		err = &os.PathError{Op: "validate private file", Path: path, Err: err}
		if flags&(os.O_CREATE|os.O_EXCL) == os.O_CREATE|os.O_EXCL {
			err = errors.Join(err, unlinkAt(dirfd, name, path))
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func unlinkAt(dirfd int, name, path string) error {
	if err := unix.Unlinkat(dirfd, name, 0); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	return nil
}

type parentDir struct {
	fd   int
	path string
}

func validateParentFD(fd int, dir string) error {
	var st unix.Stat_t
	err := unix.Fstat(fd, &st)
	if err == nil && (st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o777 != 0o700 || st.Uid != uint32(os.Geteuid())) {
		err = errors.New("expected an owner-owned directory with mode 0700")
	}
	if err == nil {
		err = checkPrivateACL(uintptr(fd))
	}
	if err != nil {
		return &os.PathError{Op: "validate private directory", Path: dir, Err: err}
	}
	return nil
}

func openParent(dir string) (*parentDir, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open private directory", Path: dir, Err: err}
	}
	if err := validateParentFD(fd, dir); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &parentDir{fd: fd, path: dir}, nil
}

func (p *parentDir) create(name string) (*os.File, error) {
	return openAt(p.fd, name, filepath.Join(p.path, name), CreateNew)
}

func (p *parentDir) publish(file *os.File, temp, base string) error {
	err := file.Close()
	if err == nil {
		if err = unix.Renameat(p.fd, temp, p.fd, base); err != nil {
			err = &os.LinkError{Op: "rename", Old: filepath.Join(p.path, temp), New: filepath.Join(p.path, base), Err: err}
		}
	}
	if err != nil {
		err = errors.Join(err, unlinkAt(p.fd, temp, filepath.Join(p.path, temp)))
	}
	return err
}

func (p *parentDir) discard(file *os.File, temp string) error {
	return errors.Join(file.Close(), unlinkAt(p.fd, temp, filepath.Join(p.path, temp)))
}

func (p *parentDir) close() error {
	return unix.Close(p.fd)
}
