//go:build !linux

// Provides unsupported-platform stubs for the Linux sandbox re-exec helper.

package sandbox

import (
	"errors"
	"fmt"
	"os"
)

func ExecHelper() error { return errors.New("sandbox: " + HelperArg + " is only supported on linux") }

func HelperMain() {
	fmt.Fprintln(os.Stderr, "cvkeharness:", ExecHelper())
	os.Exit(HelperFailedExit)
}
