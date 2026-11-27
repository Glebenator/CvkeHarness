//go:build darwin

// Checks signing key files for macOS access control lists.

package authority

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func checkPrivateACL(file *os.File) error {
	attrs := unix.Attrlist{
		Bitmapcount: unix.ATTR_BIT_MAP_COUNT,
		Commonattr:  unix.ATTR_CMN_RETURNED_ATTRS | unix.ATTR_CMN_EXTENDED_SECURITY,
	}
	var result [8]uint32
	_, _, errno := unix.Syscall6(unix.SYS_FGETATTRLIST, file.Fd(),
		uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&result)),
		unsafe.Sizeof(result), unix.FSOPT_REPORT_FULLSIZE, 0)
	if errno != 0 {
		return errno
	}
	if result[0] < 6*4 {
		return errors.New("could not read file ACL attributes")
	}
	if result[1]&unix.ATTR_CMN_EXTENDED_SECURITY != 0 {
		return errors.New("expected a private file without an extended ACL")
	}
	return nil
}
