//go:build !linux && !darwin && !windows

package approval

import (
	"errors"
	"os"
)

// flushTerminalInput is unsupported here. The broker treats the error as a
// reason to reject, because queued keystrokes could otherwise approve.
func flushTerminalInput(*os.File) error {
	return errors.New("discarding pending terminal input is not supported on this platform")
}
