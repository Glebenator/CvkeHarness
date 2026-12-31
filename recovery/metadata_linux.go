// Checks Linux extended attributes and resolves open file descriptor paths via /proc/self/fd.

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

const ancestorOpenFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC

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
