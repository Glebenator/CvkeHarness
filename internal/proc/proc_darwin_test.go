//go:build darwin

package proc

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// procState uses kill(pid, 0) for existence and kern.proc.pid for the
// zombie state (kill(2) succeeds on zombies).
func procState(pid int) (exists, zombie bool) {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return false, false
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || int(kp.Proc.P_pid) != pid {
		return false, false
	}
	return true, kp.Proc.P_stat == szomb
}

const preReapKill = true
