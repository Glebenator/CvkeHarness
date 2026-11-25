//go:build unix && !linux && !darwin

package proc

import (
	"errors"
	"syscall"
)

// procState cannot tell zombies apart here; they count as live.
func procState(pid int) (exists, zombie bool) {
	return !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH), false
}

const preReapKill = false
