//go:build linux

// Checks whether a process PID is alive and non-zombie via /proc on Linux for diagnostic tests.

package tools

import (
	"bytes"
	"os"
	"strconv"
)

func processLive(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) {
		return true
	}
	return b[i+2] != 'Z' && b[i+2] != 'X'
}
