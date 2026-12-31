//go:build !unix

// Stubs file owner UID lookup on non-Unix platforms.

package tools

import "os"

func fileOwner(os.FileInfo) (int, bool) { return 0, false }
