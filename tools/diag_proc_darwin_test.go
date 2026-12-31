//go:build darwin

// Checks whether a process PID is alive and non-zombie on macOS for diagnostic tests.

package tools

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

const szomb = 5

func processLive(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return false
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || int(kp.Proc.P_pid) != pid {
		return false
	}
	return kp.Proc.P_stat != szomb
}
