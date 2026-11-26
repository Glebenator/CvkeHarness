//go:build darwin

package tools

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// szomb is the BSD process state of a zombie (sys/proc.h SZOMB).
const szomb = 5

// processLive reports a process that exists and is not a zombie: kill(2)
// succeeds on a zombie, so its state is read from kern.proc.pid.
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
