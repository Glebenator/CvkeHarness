//go:build unix && !darwin

// Supplies the private file ACL check hook for Unix platforms other than macOS.

package privfile

import "os"

func checkPrivateACL(*os.File) error { return nil }
