//go:build unix && !linux && !darwin

// Provides fallback process exit-wait stubs for Unix platforms other than Linux and macOS.

package proc

import "os"

func (platform) waitExit(*os.Process) bool { return false }

func groupOnlyExiting(int) bool { return false }
