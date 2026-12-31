// Discards queued terminal input on Linux.

package approval

import (
	"os"

	"golang.org/x/sys/unix"
)

func flushTerminalInput(f *os.File) error {
	return unix.IoctlSetInt(int(f.Fd()), unix.TCFLSH, unix.TCIFLUSH)
}
