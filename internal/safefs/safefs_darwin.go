package safefs

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// searchFlags: Darwin has no O_PATH, so intermediate directories must be
// readable (as in v1 recovery's walk).
const searchFlags = unix.O_RDONLY

func pseudoFS(sfs *unix.Statfs_t) (string, bool) {
	name := unix.ByteSliceToString(sfs.Fstypename[:])
	switch name {
	case "devfs", "fdesc":
		return name, true
	}
	return name, false
}

// handlePath is the kernel's path for fd (fcntl F_GETPATH), which carries
// the on-disk spelling rather than the one the walk was given.
func handlePath(fd int) (string, bool) {
	buf := new([unix.PathMax]byte)
	_, _, errno := unix.Syscall(unix.SYS_FCNTL, uintptr(fd), unix.F_GETPATH, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return "", false
	}
	p := unix.ByteSliceToString(buf[:])
	if p == "" || p[0] != '/' {
		return "", false
	}
	return p, true
}
