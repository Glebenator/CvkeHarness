//go:build darwin

// Implements macOS kqueue exit waiting and exiting-process-group detection.

package proc

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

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
	szomb  = 5
	pWexit = 0x00002000
)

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
