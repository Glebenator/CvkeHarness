// Discards queued terminal input on macOS.

package approval

import (
	"os"

	"golang.org/x/sys/unix"
)

const fread = 0x1

func flushTerminalInput(f *os.File) error {
	return unix.IoctlSetPointerInt(int(f.Fd()), unix.TIOCFLUSH, fread)
}
