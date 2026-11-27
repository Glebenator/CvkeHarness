// Reports whether the current operating system supports the recovery executor.

package recovery

import (
	"errors"
	"runtime"
)

var ErrUnsupportedPlatform = errors.New("recovery executor is not supported on " + runtime.GOOS + "; use Linux (including WSL2) or macOS")

func Supported() bool {
	return runtime.GOOS == "linux" || runtime.GOOS == "darwin"
}
