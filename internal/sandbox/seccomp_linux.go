package sandbox

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Classic seccomp-BPF, hand-assembled (no libseccomp, no cgo). The filter is
// a short deny list that returns an errno, never kills, and has no notify
// action (seccomp_unotify is a plan section-1 anti-pattern). It closes the
// write and socket paths Landlock does not mediate:
//
//   - Metadata writes: Landlock (all ABIs to date) does not mediate chmod,
//     chown, utimes or xattr changes (or file_setattr(2)), so a confined
//     child could chmod ~/.ssh/id_ed25519 or reset timestamps outside
//     TMPDIR. Always denied with EPERM, TMPDIR included: utimensat is
//     denied, so touch(1) fails even on a file in TMPDIR.
//   - Truncation below Landlock ABI 3 (Debian 12, Ubuntu 22.04, RHEL 9),
//     where LANDLOCK_ACCESS_FS_TRUNCATE does not exist: truncate(2) by path
//     is denied with EPERM, and open(O_RDONLY|O_TRUNC) (openat(2) and, on
//     x86_64, open(2)) with EACCES, because Landlock v1/v2 checks only
//     READ_FILE for it and the kernel truncates any DAC-writable file it
//     can read. openat2(2) hides its flags behind a pointer the filter
//     cannot read, so it fails with ENOSYS there and libc falls back to
//     openat. Writing opens (O_WRONLY|O_TRUNC) need WRITE_FILE and are left
//     to Landlock, so "> $TMPDIR/f" keeps working.
//   - io_uring bypasses seccomp entirely (IORING_OP_SOCKET, xattr ops).
//     io_uring_setup, io_uring_enter and io_uring_register are always
//     denied.
//   - For Spec.Local commands: socket(AF_UNIX), because Landlock below ABI 9
//     cannot mediate connect() on pathname Unix sockets such as
//     /var/run/docker.sock (root-equivalent), and socketpair(AF_UNIX) of
//     any type but SOCK_STREAM and SOCK_SEQPACKET, because an unnamed
//     datagram socket can still sendto(2) a pathname socket. Denied with
//     EACCES. A connected stream or seqpacket pair reaches nothing.
//
// Syscalls of a foreign ABI (i386 via int 0x80 on x86_64, x32) are denied
// with EPERM wholesale so the deny list cannot be sidestepped. Arguments are
// compared on their low 32 bits (flags, domain and type are C ints).

// seccompArch describes the native syscall ABI; nil when unsupported.
type seccompArch struct {
	audit      uint32
	x32        bool     // reject __X32_SYSCALL_BIT numbers (x86_64 only)
	deny       []uint32 // always denied (metadata writes, io_uring)
	truncate   uint32
	open       uint32 // legacy open(2), 0 where the ABI has none
	openat     uint32
	openat2    uint32
	socket     uint32
	socketpair uint32
}

// sysFileSetattr is file_setattr(2) (Linux 6.17), numbered from the unified
// table on every architecture; x/sys/unix does not have it yet.
const sysFileSetattr = 469

// commonDeny is denied on every supported architecture.
var commonDeny = []uint32{
	unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2,
	unix.SYS_FCHOWN, unix.SYS_FCHOWNAT, unix.SYS_UTIMENSAT,
	unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_FSETXATTR, unix.SYS_SETXATTRAT,
	unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_FREMOVEXATTR, unix.SYS_REMOVEXATTRAT,
	sysFileSetattr,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
}

const (
	seccompDataNr   = 0
	seccompDataArch = 4
	seccompDataArgs = 16 // args[i] at 16+8*i; its low 32 bits first (little-endian)
	x32SyscallBit   = 0x40000000
	sockTypeMask    = 0xf // SOCK_NONBLOCK and SOCK_CLOEXEC live above it
)

func seccompArg(i uint32) uint32 { return seccompDataArgs + 8*i }

func bpfStmt(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }

func bpfJump(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

// buildFilter assembles the program. The accumulator holds the syscall
// number between checks; every argument check is a self-contained block
// that skips itself when the number does not match and reloads the number
// when it falls through, so blocks can be reordered freely and every jump is
// short and forward.
func buildFilter(a *seccompArch, denyUnix, belowABI3 bool) []unix.SockFilter {
	const (
		ld  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		and = unix.BPF_ALU | unix.BPF_AND | unix.BPF_K
		jeq = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jge = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		ret = unix.BPF_RET | unix.BPF_K
	)
	retErrno := func(e unix.Errno) unix.SockFilter { return bpfStmt(ret, unix.SECCOMP_RET_ERRNO|uint32(e)) }
	eperm := retErrno(unix.EPERM)
	prog := []unix.SockFilter{
		bpfStmt(ld, seccompDataArch),
		bpfJump(jeq, a.audit, 1, 0),
		eperm,
		bpfStmt(ld, seccompDataNr),
	}
	if a.x32 {
		prog = append(prog, bpfJump(jge, x32SyscallBit, 0, 1), eperm)
	}
	deny := append([]uint32(nil), a.deny...)
	if belowABI3 {
		deny = append(deny, a.truncate)
	}
	for _, nr := range deny {
		prog = append(prog, bpfJump(jeq, nr, 0, 1), eperm)
	}
	if belowABI3 {
		prog = append(prog, bpfJump(jeq, a.openat2, 0, 1), retErrno(unix.ENOSYS))
		// (flags & (O_TRUNC|O_ACCMODE)) == O_TRUNC: read-only truncating open.
		readTrunc := func(nr, flagsArg uint32) []unix.SockFilter {
			return []unix.SockFilter{
				bpfJump(jeq, nr, 0, 5),
				bpfStmt(ld, seccompArg(flagsArg)),
				bpfStmt(and, unix.O_TRUNC|unix.O_ACCMODE),
				bpfJump(jeq, unix.O_TRUNC, 0, 1),
				retErrno(unix.EACCES),
				bpfStmt(ld, seccompDataNr),
			}
		}
		prog = append(prog, readTrunc(a.openat, 2)...)
		if a.open != 0 {
			prog = append(prog, readTrunc(a.open, 1)...)
		}
	}
	if denyUnix {
		prog = append(prog,
			bpfJump(jeq, a.socket, 0, 4),
			bpfStmt(ld, seccompArg(0)),
			bpfJump(jeq, unix.AF_UNIX, 0, 1),
			retErrno(unix.EACCES),
			bpfStmt(ld, seccompDataNr),

			bpfJump(jeq, a.socketpair, 0, 8),
			bpfStmt(ld, seccompArg(0)),
			bpfJump(jeq, unix.AF_UNIX, 0, 5),
			bpfStmt(ld, seccompArg(1)),
			bpfStmt(and, sockTypeMask),
			bpfJump(jeq, unix.SOCK_STREAM, 2, 0),
			bpfJump(jeq, unix.SOCK_SEQPACKET, 1, 0),
			retErrno(unix.EACCES),
			bpfStmt(ld, seccompDataNr),
		)
	}
	return append(prog, bpfStmt(ret, unix.SECCOMP_RET_ALLOW))
}

var errNoSeccomp = errors.New("seccomp filter not supported on " + runtime.GOARCH)

// installSeccomp installs the Tier A filter on the calling thread (no TSYNC:
// like Landlock it reaches the target through execve from this thread).
// no_new_privs must already be set.
func installSeccomp(abi int, local bool) error {
	if nativeArch == nil {
		if local {
			return errNoSeccomp
		}
		return nil
	}
	prog := buildFilter(nativeArch, local, abi < 3)
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	_, _, errno := unix.Syscall(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER,
		uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(&fprog)
	runtime.KeepAlive(prog)
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	return nil
}
