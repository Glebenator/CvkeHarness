//go:build !unix

package config

import (
	"os/exec"
	"time"
)

func configureExecCmd(cmd *exec.Cmd) {
	cmd.WaitDelay = 2 * time.Second
}
