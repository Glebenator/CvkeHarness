//go:build unix && !linux && !darwin

package proc

import (
	"errors"
	"syscall"
)

func procState(pid int) (exists, zombie bool) {
	return !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH), false
}

const preReapKill = false
