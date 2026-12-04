//go:build unix

// Opens owner-only files and directories and checks Unix ownership and permissions.

package privfile

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func Open(path string, flags int) (*os.File, error) {
	return openAt(unix.AT_FDCWD, path, path, flags)
}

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

func openParent(dir string) (*parentDir, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open private directory", Path: dir, Err: err}
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err == nil && (st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o777 != 0o700 || st.Uid != uint32(os.Geteuid())) {
		err = errors.New("expected an owner-owned directory with mode 0700")
	}
	if err == nil {
		err = checkPrivateACL(uintptr(fd))
	}
	if err != nil {
		unix.Close(fd)
		return nil, &os.PathError{Op: "validate private directory", Path: dir, Err: err}
	}
	return &parentDir{fd: fd, path: dir}, nil
}

func (p *parentDir) create(name string) (*os.File, error) {
	return openAt(p.fd, name, filepath.Join(p.path, name), CreateNew)
}

func (p *parentDir) rename(_ *os.File, from, to string) error {
	if err := unix.Renameat(p.fd, from, p.fd, to); err != nil {
		return &os.LinkError{Op: "rename", Old: filepath.Join(p.path, from), New: filepath.Join(p.path, to), Err: err}
	}
	return nil
}

func (p *parentDir) remove(_ *os.File, name string) error {
	return unlinkAt(p.fd, name, filepath.Join(p.path, name))
}

func (p *parentDir) close() error {
	return unix.Close(p.fd)
}
