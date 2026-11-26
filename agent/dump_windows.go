//go:build windows

package agent

import (
	"fmt"
	"os"
)

// openPrivateAppend opens path for appending, creating it. Windows has no
// O_NOFOLLOW: an existing path must not be a symlink or reparse point and
// must be a regular file. Its ACL is the user profile's default.
func openPrivateAppend(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}

func dumpPermsEnforced() bool { return false }
