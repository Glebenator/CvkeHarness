package approval

import (
	"os"

	"golang.org/x/sys/unix"
)

// flushTerminalInput discards input the terminal has received but the
// program has not read (tcflush(fd, TCIFLUSH)).
func flushTerminalInput(f *os.File) error {
	return unix.IoctlSetInt(int(f.Fd()), unix.TCFLSH, unix.TCIFLUSH)
}
