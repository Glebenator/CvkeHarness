// Supplies the macOS terminal attribute request for approval tests.

package approval

import "golang.org/x/sys/unix"

const ioctlGetTermios = unix.TIOCGETA
