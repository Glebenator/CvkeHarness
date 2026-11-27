//go:build unix && !darwin

package authority

import "os"

func checkPrivateACL(*os.File) error { return nil }
