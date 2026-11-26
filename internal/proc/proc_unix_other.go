//go:build unix && !linux && !darwin

package proc

import "os"

// waitExit is not implemented here: the group is killed right after Wait
// reaps the leader (see the package doc for the residual pgid-reuse window).
func (platform) waitExit(*os.Process) bool { return false }

func groupOnlyExiting(int) bool { return false }
