//go:build unix && !linux && !darwin

package proc

import "os"

func (platform) waitExit(*os.Process) bool { return false }

func groupOnlyExiting(int) bool { return false }
