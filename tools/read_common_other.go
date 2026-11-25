//go:build !unix

package tools

import "os"

// fileOwner is unavailable without Unix ownership; callers fail closed.
func fileOwner(os.FileInfo) (int, bool) { return 0, false }
