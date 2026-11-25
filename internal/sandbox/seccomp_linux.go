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
//     chown, utimes or xattr changes, so a confined child could chmod
//     ~/.ssh/id_ed25519 or reset timestamps outside TMPDIR. Always denied
//     with EPERM.
//   - truncate(2) by path is unmediated below Landlock ABI 3 (Debian 12,
//     Ubuntu 22.04, RHEL 9), so it is denied there.
//   - io_uring bypasses seccomp entirely (IORING_OP_SOCKET, xattr ops).
//     Always denied.
//   - socket(AF_UNIX) for Spec.Local commands: Landlock below ABI 9 cannot
//     mediate connect() on pathname Unix sockets such as
//     /var/run/docker.sock (root-equivalent). Denied with EACCES.
//     socketpair(2) stays allowed: an unnamed pair reaches nothing.
//
// Syscalls of a foreign ABI (i386 via int 0x80 on x86_64, x32) are denied
// with EPERM wholesale so the deny list cannot be sidestepped.

// seccompArch describes the native syscall ABI; nil when unsupported.
type seccompArch struct {
	audit    uint32
	x32      bool     // reject __X32_SYSCALL_BIT numbers (x86_64 only)
	deny     []uint32 // always denied (metadata writes, io_uring)
	truncate uint32
	socket   uint32
}

const (
	seccompDataNr   = 0
	seccompDataArch = 4
	seccompDataArg0 = 16 // low 32 bits on little-endian; the kernel reads an int
	x32SyscallBit   = 0x40000000
)

func bpfStmt(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }

func bpfJump(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

// buildFilter assembles the program. Every check is "jeq nr; ret errno",
// so jumps never exceed 3 and the layout stays trivially auditable.
func buildFilter(a *seccompArch, denyUnix, denyTruncate bool) []unix.SockFilter {
	const (
		ld  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jge = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		ret = unix.BPF_RET | unix.BPF_K
	)
	eperm := bpfStmt(ret, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))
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
	if denyTruncate {
		deny = append(deny, a.truncate)
	}
	for _, nr := range deny {
		prog = append(prog, bpfJump(jeq, nr, 0, 1), eperm)
	}
	if denyUnix {
		prog = append(prog,
			bpfJump(jeq, a.socket, 0, 3),
			bpfStmt(ld, seccompDataArg0),
			bpfJump(jeq, unix.AF_UNIX, 0, 1),
			bpfStmt(ret, unix.SECCOMP_RET_ERRNO|uint32(unix.EACCES)))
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
