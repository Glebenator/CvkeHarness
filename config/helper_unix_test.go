//go:build unix

package config

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
)

// orphanPIDEnv names the file where spawnDetachedSleeper records the
// detached sleeper's pid, so the test can end it.
const orphanPIDEnv = "CVKE_TEST_ORPHAN_PIDFILE"

// spawnDetachedSleeper starts a copy of the test binary in its own session
// (so a process-group kill cannot reach it) that inherits stdout and sleeps.
func spawnDetachedSleeper() {
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecHelperProcess$")
	cmd.Env = []string{testExecHelperEnv + "=sleep-long"}
	cmd.Stdout = os.Stdout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() == nil {
		if path := os.Getenv(orphanPIDEnv); path != "" {
			_ = os.WriteFile(path, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
		}
	}
}

// killDetachedSleeper ends the sleeper recorded in pidFile, if one started.
func killDetachedSleeper(t *testing.T, pidFile string) {
	t.Helper()
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	if pid, err := strconv.Atoi(string(b)); err == nil && pid > 0 {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}
