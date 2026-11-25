package safefs

import "golang.org/x/sys/unix"

// searchFlags: Darwin has no O_PATH, so intermediate directories must be
// readable (as in v1 recovery's walk).
const searchFlags = unix.O_RDONLY
