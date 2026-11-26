package shell

import (
	"os"
	"testing"

	"github.com/glebenator/cvkeharness/internal/sandbox"
)

// The Linux Tier A runner re-executes this test binary as its helper.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == sandbox.HelperArg {
		sandbox.HelperMain()
	}
	os.Exit(m.Run())
}
