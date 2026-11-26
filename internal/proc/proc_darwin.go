//go:build darwin

package proc

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// waitExit blocks until the leader has exited without reaping it: a
// kqueue EVFILT_PROC/NOTE_EXIT filter fires when the process becomes a
// zombie, and only Cmd.Wait reaps it, so its pid and pgid stay reserved
// while the group is killed. It reports false if the exit could not be
// observed (the caller then kills after the reap).
func (platform) waitExit(p *os.Process) bool {
	kq, err := unix.Kqueue()
	if err != nil {
		return false
	}
	defer unix.Close(kq)
	var ev unix.Kevent_t
	unix.SetKevent(&ev, p.Pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	ev.Fflags = unix.NOTE_EXIT
	changes := []unix.Kevent_t{ev}
	out := make([]unix.Kevent_t, 1)
	for {
		n, err := unix.Kevent(kq, changes, out, nil)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ESRCH):
			// Not attachable: it already exited and, being our unreaped
			// child, is a zombie.
			return true
		case err != nil:
			return false
		case n == 0:
			continue
		}
		if out[0].Flags&unix.EV_ERROR != 0 {
			return unix.Errno(out[0].Data) == unix.ESRCH
		}
		return out[0].Fflags&unix.NOTE_EXIT != 0
	}
}

const (
	szomb  = 5          // SZOMB in <sys/proc.h>
	pWexit = 0x00002000 // P_WEXIT: kinfo_proc reports P_LEXIT as this flag
)

// groupOnlyExiting reports whether every remaining member of pgid is a
// zombie or already exiting. XNU's killpg skips both and returns EPERM when
// it signalled nobody, which is the normal state right after the leader
// exited (or was killed) and before it is reaped; that EPERM is not a
// failure.
func groupOnlyExiting(pgid int) bool {
	kps, err := unix.SysctlKinfoProcSlice("kern.proc.pgrp", pgid)
	if err != nil {
		return false
	}
	for _, kp := range kps {
		if kp.Proc.P_stat != szomb && kp.Proc.P_flag&pWexit == 0 {
			return false
		}
	}
	return true
}
