//go:build !linux && !darwin && !windows

// Reports that discarding queued terminal input is unavailable on this platform.

package approval

import (
	"errors"
	"os"
)

func flushTerminalInput(*os.File) error {
	return errors.New("discarding pending terminal input is not supported on this platform")
}
