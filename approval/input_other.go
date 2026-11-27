//go:build !linux && !darwin

// Selects the asynchronous terminal reader outside Linux and macOS.

package approval

import "os"

func newTerminalPort(*os.File) inputPort { return nil }
