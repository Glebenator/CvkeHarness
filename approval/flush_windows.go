// Discards queued console input on Windows.

package approval

import (
	"os"

	"golang.org/x/sys/windows"
)

func flushTerminalInput(f *os.File) error {
	return windows.FlushConsoleInputBuffer(windows.Handle(f.Fd()))
}
