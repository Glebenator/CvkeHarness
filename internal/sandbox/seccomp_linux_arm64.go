package sandbox

import "golang.org/x/sys/unix"

// arm64 uses the generic syscall table: no legacy chmod/chown/utime(s).
var nativeArch = &seccompArch{
	audit: unix.AUDIT_ARCH_AARCH64,
	deny: []uint32{
		unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2,
		unix.SYS_FCHOWN, unix.SYS_FCHOWNAT, unix.SYS_UTIMENSAT,
		unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_FSETXATTR, unix.SYS_SETXATTRAT,
		unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_FREMOVEXATTR, unix.SYS_REMOVEXATTRAT,
		unix.SYS_IO_URING_SETUP,
	},
	truncate: unix.SYS_TRUNCATE,
	socket:   unix.SYS_SOCKET,
}
