//go:build linux

package proc

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// waitExit blocks until the leader has exited without reaping it
// (waitid WNOWAIT), so its pid and pgid stay reserved while the group is
// killed. It reports false if the exit could not be observed.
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

// groupOnlyZombies is not needed on Linux: kill(2) on a group holding only
// a zombie succeeds.
func groupOnlyZombies(int) bool { return false }
