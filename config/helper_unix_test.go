//go:build unix

package config

import (
	"os"
	"os/exec"
	"syscall"
)

// spawnDetachedSleeper starts a copy of the test binary in its own session
// (so a process-group kill cannot reach it) that inherits stdout and sleeps.
func spawnDetachedSleeper() {
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecHelperProcess$")
	cmd.Env = []string{testExecHelperEnv + "=sleep-short"}
	cmd.Stdout = os.Stdout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	_ = cmd.Start()
}
