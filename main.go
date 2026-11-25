// Command cvkeharness is a local-first operations agent that runs DevOps and
// shell tools under an immutable security policy.
package main

import (
	"fmt"
	"os"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/cmd"
)

func main() {
	// Harden before anything loads secrets or the grant key.
	if err := authority.HardenProcess(); err != nil {
		fmt.Fprintf(os.Stderr, "cvkeharness: refusing to start without process hardening: %v\n", err)
		os.Exit(1)
	}
	os.Exit(cmd.Execute())
}
