// Command cvkeharness is a local-first operations agent that runs DevOps and
// shell tools under an immutable security policy.
package main

import (
	"os"

	"github.com/glebenator/cvkeharness/cmd"
)

func main() {
	os.Exit(cmd.Execute())
}
