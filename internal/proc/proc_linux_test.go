//go:build linux

package proc

import (
	"bytes"
	"os"
	"strconv"
)

// procState reads /proc/PID/stat: the state letter follows the last ')'.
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
