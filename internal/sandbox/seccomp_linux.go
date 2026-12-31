// Builds and installs Linux seccomp-BPF filters for metadata writes, fallbacks, and local sockets.

package sandbox

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

type seccompArch struct {
	audit      uint32
	x32        bool
	deny       []uint32
	truncate   uint32
	open       uint32
	openat     uint32
	openat2    uint32
	socket     uint32
	socketpair uint32
}

const sysFileSetattr = 469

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
	seccompDataArgs = 16
	x32SyscallBit   = 0x40000000
	sockTypeMask    = 0xf
)

func seccompArg(i uint32) uint32 { return seccompDataArgs + 8*i }

func bpfStmt(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }

func bpfJump(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

func buildFilter(a *seccompArch, local, belowABI3 bool) []unix.SockFilter {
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
	if local {
		eacces := retErrno(unix.EACCES)
		prog = append(prog,
			bpfJump(jeq, a.socket, 0, 1),
			eacces,

			bpfJump(jeq, a.socketpair, 0, 8),
			bpfStmt(ld, seccompArg(0)),
			bpfJump(jeq, unix.AF_UNIX, 0, 4),
			bpfStmt(ld, seccompArg(1)),
			bpfStmt(and, sockTypeMask),
			bpfJump(jeq, unix.SOCK_STREAM, 2, 0),
			bpfJump(jeq, unix.SOCK_SEQPACKET, 1, 0),
			eacces,
			bpfStmt(ld, seccompDataNr),
		)
	}
	return append(prog, bpfStmt(ret, unix.SECCOMP_RET_ALLOW))
}

var errNoSeccomp = errors.New("seccomp filter not supported on " + runtime.GOARCH)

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
