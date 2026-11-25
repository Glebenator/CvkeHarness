package approval

import (
	"os"

	"golang.org/x/sys/unix"
)

// fread is FREAD from <sys/fcntl.h>: TIOCFLUSH with FREAD flushes input only.
const fread = 0x1

// flushTerminalInput discards input the terminal has received but the
// program has not read (tcflush(fd, TCIFLUSH) is TIOCFLUSH/FREAD on macOS).
func flushTerminalInput(f *os.File) error {
	return unix.IoctlSetPointerInt(int(f.Fd()), unix.TIOCFLUSH, fread)
}
