// Defines the Linux amd64 syscall table for seccomp filter construction.

package sandbox

import "golang.org/x/sys/unix"

var nativeArch = &seccompArch{
	audit: unix.AUDIT_ARCH_X86_64,
	x32:   true,
	deny: append([]uint32{
		unix.SYS_CHMOD, unix.SYS_CHOWN, unix.SYS_LCHOWN,
		unix.SYS_UTIME, unix.SYS_UTIMES, unix.SYS_FUTIMESAT,
	}, commonDeny...),
	truncate:   unix.SYS_TRUNCATE,
	open:       unix.SYS_OPEN,
	openat:     unix.SYS_OPENAT,
	openat2:    unix.SYS_OPENAT2,
	socket:     unix.SYS_SOCKET,
	socketpair: unix.SYS_SOCKETPAIR,
}
