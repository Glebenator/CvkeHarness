//go:build linux || darwin

package approval

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// selectPollInterval bounds how long a cancelled prompt waits before it
// notices ctx is done.
const selectPollInterval = 50 * time.Millisecond

// selectPort reads a terminal only after select(2) reports pending input, so
// no read is ever in flight once read returns: a cancelled prompt cannot
// leave behind a read that would consume the next prompt's keystrokes.
// select is used rather than poll because macOS poll does not support ttys.
type selectPort struct {
	fd int
}

func newTerminalPort(f *os.File) inputPort {
	fd := int(f.Fd())
	if fd < 0 || fd >= unix.FD_SETSIZE {
		return nil
	}
	return &selectPort{fd: fd}
}

func (s *selectPort) begin() {}

func (s *selectPort) pending() (bool, error) {
	for {
		ready, err := s.waitReadable(0)
		if !errors.Is(err, unix.EINTR) {
			return ready, err
		}
	}
}

func (s *selectPort) waitReadable(timeout time.Duration) (bool, error) {
	var fds unix.FdSet
	fds.Set(s.fd)
	tv := unix.NsecToTimeval(timeout.Nanoseconds())
	n, err := unix.Select(s.fd+1, &fds, nil, nil, &tv)
	return n > 0 && fds.IsSet(s.fd), err
}

func (s *selectPort) read(ctx context.Context, p []byte) (int, error) {
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		ready, err := s.waitReadable(selectPollInterval)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return 0, err
		}
		if !ready {
			continue
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		k, err := unix.Read(s.fd, p)
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			return 0, err
		}
		if k == 0 {
			return 0, io.EOF
		}
		return k, nil
	}
}
