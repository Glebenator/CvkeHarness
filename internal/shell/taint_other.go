//go:build !unix

// Provides fallback file-ownership helpers for taint classification on non-Unix platforms.

package shell

import "os"

func foreignOwner(os.FileInfo) (bool, bool) { return false, false }

func ownedByUser(os.FileInfo) bool { return false }
