//go:build unix

// Checks Unix file UID ownership for shared-path and private-temp taint classification.

package shell

import (
	"os"
	"syscall"
)

func foreignOwner(info os.FileInfo) (foreign, known bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid != 0 && int(stat.Uid) != os.Geteuid(), ok
}

func ownedByUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid()
}
