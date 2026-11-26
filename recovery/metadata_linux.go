package recovery

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func checkExtendedMetadata(fd int) error {
	n, err := unix.Flistxattr(fd, nil)
	if errors.Is(err, unix.ENOTSUP) {
		return nil
	}
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("extended attributes/ACLs require a metadata-capable recovery backend")
	}
	return nil
}

// ancestorOpenFlags opens a parent directory for identity checks only.
const ancestorOpenFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC

// kernelPath is the kernel's path for fd (readlink /proc/self/fd/N); "" when
// procfs is unavailable or the directory is no longer reachable by name.
func kernelPath(fd int) string {
	buf := make([]byte, 4096)
	n, err := unix.Readlink("/proc/self/fd/"+strconv.Itoa(fd), buf)
	if err != nil || n <= 0 || n >= len(buf) {
		return ""
	}
	p := string(buf[:n])
	if !strings.HasPrefix(p, "/") || strings.HasSuffix(p, " (deleted)") {
		return ""
	}
	return p
}
