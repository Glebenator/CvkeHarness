package sandbox

import (
	"os"
	"syscall"
	"testing"
)

// probeArg re-execs the test binary as a probe target inside the sandbox.
const probeArg = "__sandbox_probe"

// probeMain is set by platform test files that have probes.
var probeMain = func([]string) int { return 2 }

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case HelperArg:
			HelperMain()
		case probeArg:
			// syscall.Exit skips the race detector's 1s exit sleep.
			syscall.Exit(probeMain(os.Args[2:]))
		}
	}
	os.Exit(m.Run())
}
