//go:build unix

// Opens private signing key files and checks Unix ownership and permissions.

package authority

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func openPrivate(path string, flags int) (*os.File, error) {
	file, err := os.OpenFile(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil {
		stat := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || stat.Uid != uint32(os.Geteuid()) {
			err = errors.New("expected an owner-owned regular file with mode 0600")
		}
	}
	if err == nil {
		err = checkPrivateACL(file)
	}
	if err != nil {
		file.Close()
		return nil, &os.PathError{Op: "validate private file", Path: path, Err: err}
	}
	return file, nil
}
