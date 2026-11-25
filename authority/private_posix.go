//go:build unix && !darwin

package authority

import "os"

// POSIX access ACLs are restricted by the group-class mask in stat's mode.
func checkPrivateACL(*os.File) error { return nil }
