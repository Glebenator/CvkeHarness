// Defines the Linux arm64 syscall table for seccomp filter construction.

package sandbox

import "golang.org/x/sys/unix"

var nativeArch = &seccompArch{
	audit:      unix.AUDIT_ARCH_AARCH64,
	deny:       commonDeny,
	truncate:   unix.SYS_TRUNCATE,
	openat:     unix.SYS_OPENAT,
	openat2:    unix.SYS_OPENAT2,
	socket:     unix.SYS_SOCKET,
	socketpair: unix.SYS_SOCKETPAIR,
}
