// Dispatches test-binary invocations for the sandbox re-exec helper and in-sandbox probes.

package sandbox

import (
	"os"
	"syscall"
	"testing"
)

const probeArg = "__sandbox_probe"

var probeMain = func([]string) int { return 2 }

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case HelperArg:
			HelperMain()
		case probeArg:
			syscall.Exit(probeMain(os.Args[2:]))
		}
	}
	os.Exit(m.Run())
}
