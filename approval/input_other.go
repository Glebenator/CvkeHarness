//go:build !linux && !darwin

package approval

import "os"

func newTerminalPort(*os.File) inputPort { return nil }
