package sandbox

import "golang.org/x/sys/unix"

// arm64 uses the generic syscall table: no legacy open, chmod, chown or
// utime(s).
var nativeArch = &seccompArch{
	audit:      unix.AUDIT_ARCH_AARCH64,
	deny:       commonDeny,
	truncate:   unix.SYS_TRUNCATE,
	openat:     unix.SYS_OPENAT,
	openat2:    unix.SYS_OPENAT2,
	socket:     unix.SYS_SOCKET,
	socketpair: unix.SYS_SOCKETPAIR,
}
