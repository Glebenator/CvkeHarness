//go:build linux

// Reads Linux /proc stat files to inspect process existence and zombie state in tests.

package proc

import (
	"bytes"
	"os"
	"strconv"
)

func procState(pid int) (exists, zombie bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false, false
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) {
		return true, false
	}
	return true, b[i+2] == 'Z' || b[i+2] == 'X'
}

const preReapKill = true
