//go:build linux || darwin

package tui

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// queryBackground writes the background-colour and cursor-position queries
// to out and collects the terminal's reply from in, in raw mode, until the
// cursor report arrives or timeout passes. A process outside the terminal's
// foreground group never queries: changing the terminal mode from the
// background stops it with SIGTTOU.
func queryBackground(in, out *os.File, timeout time.Duration, requireForeground bool) (string, error) {
	fd := int(in.Fd())
	if !term.IsTerminal(fd) || !term.IsTerminal(int(out.Fd())) {
		return "", errNoQuery
	}
	if requireForeground {
		pgrp, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
		if err != nil || pgrp != unix.Getpgrp() {
			return "", errNoQuery
		}
	}
	old, err := term.MakeRaw(fd)
	if err != nil {
		return "", errNoQuery
	}
	defer func() { _ = term.Restore(fd, old) }()
	if _, err := out.WriteString("\x1b]11;?\x1b\\\x1b[6n"); err != nil {
		return "", err
	}
	deadline := time.Now().Add(timeout)
	var reply []byte
	buf := make([]byte, 64)
	for len(reply) < 512 {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return string(reply), errors.New("terminal did not answer")
		}
		ms := int(remaining / time.Millisecond)
		if ms == 0 {
			ms = 1
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, ms)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return string(reply), err
		}
		if n == 0 || fds[0].Revents&unix.POLLIN == 0 {
			if fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
				return string(reply), errors.New("terminal closed")
			}
			continue
		}
		r, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil || r <= 0 {
			return string(reply), errors.New("terminal closed")
		}
		reply = append(reply, buf[:r]...)
		if cursorReportEnd(reply) >= 0 {
			return string(reply), nil
		}
	}
	return string(reply), errors.New("terminal reply too long")
}
