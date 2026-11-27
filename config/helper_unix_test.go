//go:build unix

// Starts a detached sleeper for secret helper timeout tests on Unix.

package config

import (
	"os"
	"os/exec"
	"syscall"
)

func spawnDetachedSleeper() error {
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecHelperProcess$")
	cmd.Env = []string{testExecHelperEnv + "=sleep", helperWatchEnv + "=" + os.Getenv(helperWatchEnv)}
	cmd.Stdout = os.Stdout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}
