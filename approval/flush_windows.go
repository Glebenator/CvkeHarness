package approval

import (
	"os"

	"golang.org/x/sys/windows"
)

// flushTerminalInput discards pending console input events.
func flushTerminalInput(f *os.File) error {
	return windows.FlushConsoleInputBuffer(windows.Handle(f.Fd()))
}
