//go:build unix

package agent

import (
	"fmt"
	"os"
	"syscall"
)

// openPrivateAppend opens path for appending without following a symlink
// in its last component, creating it 0600. An existing file must be a
// regular file with one link, owned by the effective user, and readable by
// nobody else.
func openPrivateAppend(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.Mode().IsRegular():
		err = fmt.Errorf("%s is not a regular file", path)
	case !ok || int(st.Uid) != os.Geteuid():
		err = fmt.Errorf("%s is not owned by you", path)
	case st.Nlink != 1:
		err = fmt.Errorf("%s has other hard links", path)
	case info.Mode().Perm()&0o077 != 0:
		err = fmt.Errorf("%s has mode %04o and others can read it; make it private with: chmod 600 %s", path, info.Mode().Perm(), path)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func dumpPermsEnforced() bool { return true }
