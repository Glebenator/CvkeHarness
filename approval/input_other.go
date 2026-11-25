//go:build !linux && !darwin

package approval

import "os"

// newTerminalPort returns nil: on this platform terminal input uses the
// generic asyncPort, which discards a stale read's late result.
func newTerminalPort(*os.File) inputPort { return nil }
