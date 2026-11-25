//go:build unix

package cmd

import (
	"os"
	"path/filepath"
	"syscall"
)

// chainIsPrivate mirrors config's ancestor rule: every directory from dir up
// to the root is owned by root or the current uid and is not group- or
// other-writable.
func chainIsPrivate(dir string) bool {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	me := uint32(os.Geteuid())
	for p := real; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || (st.Uid != 0 && st.Uid != me) || fi.Mode().Perm()&0o022 != 0 {
			return false
		}
		if filepath.Dir(p) == p {
			return true
		}
	}
}
