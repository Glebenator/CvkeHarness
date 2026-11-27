// Implements macOS pseudo-filesystem detection and F_GETPATH descriptor path lookup.

package safefs

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

const searchFlags = unix.O_RDONLY

func pseudoFS(sfs *unix.Statfs_t) (string, bool) {
	name := unix.ByteSliceToString(sfs.Fstypename[:])
	switch name {
	case "devfs", "fdesc":
		return name, true
	}
	return name, false
}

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
