//go:build unix && !darwin

// Supplies the signing key ACL check hook for Unix platforms other than macOS.

package authority

import "os"

func checkPrivateACL(*os.File) error { return nil }
