//go:build unix

// Extracts file owner UIDs from Unix stat metadata for read tools.

package tools

import (
	"os"
	"syscall"
)

func fileOwner(info os.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
