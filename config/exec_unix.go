//go:build unix

package config

import (
	"errors"
	"os/exec"
	"syscall"
	"time"
)

// configureExecCmd isolates an exec:// helper into its own session so
// cancellation tears down the entire process group cleanly without EPERM
// (plan 2.1: Setsid: true only, never + Setpgid).
func configureExecCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
}
