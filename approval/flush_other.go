//go:build !linux && !darwin && !windows

package approval

import (
	"errors"
	"os"
)

func flushTerminalInput(*os.File) error {
	return errors.New("discarding pending terminal input is not supported on this platform")
}
