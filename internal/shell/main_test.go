// Routes sandbox helper re-exec invocations during shell package test runs.

package shell

import (
	"os"
	"testing"

	"github.com/glebenator/cvkeharness/internal/sandbox"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == sandbox.HelperArg {
		sandbox.HelperMain()
	}
	os.Exit(m.Run())
}
