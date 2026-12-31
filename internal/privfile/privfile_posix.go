//go:build unix && !darwin

// Supplies the private file ACL check hook for Unix platforms other than macOS.

package privfile

func checkPrivateACL(uintptr) error { return nil }
