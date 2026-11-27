//go:build unix && !linux && !darwin

// Queries process existence via signal zero on Unix platforms other than Linux and macOS.

package proc

import (
	"errors"
	"syscall"
)

func procState(pid int) (exists, zombie bool) {
	return !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH), false
}

const preReapKill = false
