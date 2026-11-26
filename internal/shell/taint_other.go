//go:build !unix

package shell

import "os"

func ownedByCurrentUser(os.FileInfo) bool { return false }
