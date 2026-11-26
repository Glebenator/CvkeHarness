//go:build linux

package tools

import (
	"bytes"
	"os"
	"strconv"
)

// processLive reports a process that exists and is not a zombie. An
// orphaned grandchild stays a zombie until init reaps it, which never
// happens in a container without an init, so existence alone is not
// liveness.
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
