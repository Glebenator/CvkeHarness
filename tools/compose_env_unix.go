//go:build unix

package tools

import (
	"fmt"
	"io"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"

	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/safefs"
)

// openEnvAt opens name, an environment file whose name alone made safefs
// refuse it (see composeEnvNameOnly), relative to the held project
// directory dir: never through a symlink (O_NOFOLLOW on the final
// component; dir and its ancestors were walked by safefs), and only a
// regular, single-link file that is not, by path or by identity, an entry
// of the protected set. It applies every safefs rule except the
// credential-name rule, which is what the project's own .env trips.
func openEnvAt(dir *safefs.Dir, name string, set protected.Set) ([]byte, string, error) {
	real := dir.ChildPath(name)
	if _, ok := set.Contains(real); ok {
		return nil, "", safefs.ErrProtected
	}
	fd, err := unix.Openat(int(dir.File().Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	switch {
	case err == unix.ELOOP:
		return nil, "", safefs.ErrSymlink
	case err == unix.ENOENT:
		return nil, "", fs.ErrNotExist
	case err != nil:
		return nil, "", &fs.PathError{Op: "open", Path: real, Err: err}
	}
	f := os.NewFile(uintptr(fd), real)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, "", err
	}
	switch {
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		return nil, "", safefs.ErrSymlink
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, "", safefs.ErrNotRegular
	case st.Nlink != 1:
		return nil, "", safefs.ErrHardLink
	}
	for _, entry := range set.List() {
		if entry.Pattern {
			continue
		}
		var pst unix.Stat_t
		if unix.Stat(entry.Path, &pst) == nil && uint64(pst.Dev) == uint64(st.Dev) && uint64(pst.Ino) == uint64(st.Ino) {
			return nil, "", safefs.ErrProtected
		}
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		return nil, "", err
	}
	data, err := io.ReadAll(io.LimitReader(f, composeSpecCap+1))
	if err == nil && len(data) > composeSpecCap {
		err = fmt.Errorf("%s is larger than 512 KB", name)
	}
	return data, real, err
}
