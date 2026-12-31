// Checks macOS extended attributes and ACLs and resolves open file descriptor paths via F_GETPATH.

package recovery

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"runtime"
	"strings"
	"unsafe"
)

func checkExtendedMetadata(fd int) error {
	n, err := unix.Flistxattr(fd, nil)
	if err != nil && !errors.Is(err, unix.ENOTSUP) {
		return err
	}
	if n > 0 {
		names := make([]byte, n)
		if _, err := unix.Flistxattr(fd, names); err != nil {
			return err
		}
		for _, name := range strings.Split(string(names), "\x00") {
			if name != "" && name != "com.apple.provenance" {
				return fmt.Errorf("extended attribute %q requires a metadata-capable recovery backend", name)
			}
		}
	}
	var attrs unix.Attrlist
	attrs.Bitmapcount = unix.ATTR_BIT_MAP_COUNT
	attrs.Commonattr = unix.ATTR_CMN_EXTENDED_SECURITY
	buf := make([]byte, 4096)
	_, _, errno := unix.Syscall6(unix.SYS_FGETATTRLIST, uintptr(fd), uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	runtime.KeepAlive(&attrs)
	runtime.KeepAlive(buf)
	if errno != 0 {
		return fmt.Errorf("inspect file ACL: %w", errno)
	}
	if len(buf) >= 12 && (buf[8] != 0 || buf[9] != 0 || buf[10] != 0 || buf[11] != 0) {
		return fmt.Errorf("macOS ACLs require a metadata-capable recovery backend")
	}
	return nil
}

const ancestorOpenFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC

func kernelPath(fd int) string {
	buf := new([unix.PathMax]byte)
	_, _, errno := unix.Syscall(unix.SYS_FCNTL, uintptr(fd), unix.F_GETPATH, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return ""
	}
	p := unix.ByteSliceToString(buf[:])
	if p == "" || p[0] != '/' {
		return ""
	}
	return p
}
