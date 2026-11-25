package safefs

import "golang.org/x/sys/unix"

// searchFlags opens intermediate directories with O_PATH, which needs only
// search permission (like the kernel's own walk) and grants no read access.
const searchFlags = unix.O_PATH
