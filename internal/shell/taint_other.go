//go:build !unix

package shell

import "os"

func foreignOwner(os.FileInfo) (bool, bool) { return false, false }
