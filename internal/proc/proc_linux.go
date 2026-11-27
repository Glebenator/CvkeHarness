//go:build linux

// Implements Linux waitid exit waiting without reaping the leader process.

package proc

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func (platform) waitExit(p *os.Process) bool {
	for {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PID, p.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err == nil
	}
}

func groupOnlyExiting(int) bool { return false }
