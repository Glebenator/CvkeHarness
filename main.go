// Package main starts the CvkeHarness command-line application.
package main

import (
	"fmt"
	"os"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/cmd"
)

func main() {
	if err := authority.HardenProcess(); err != nil {
		fmt.Fprintf(os.Stderr, "cvkeharness: refusing to start without process hardening: %v\n", err)
		os.Exit(1)
	}
	os.Exit(cmd.Execute())
}
