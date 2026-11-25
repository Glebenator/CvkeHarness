//go:build unix

package shell

import (
	"os"

	"golang.org/x/sys/unix"
)

func openGlobDir(name string) (*os.File, error) {
	// O_DIRECTORY rejects a concurrently substituted FIFO without opening
	// it. Plain os.Open could hang assessment before the tool's timeout.
	for {
		fd, err := unix.Open(name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "open glob directory", Path: name, Err: err}
		}
		return os.NewFile(uintptr(fd), name), nil
	}
}
