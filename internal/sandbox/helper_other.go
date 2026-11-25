//go:build !linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
)

// ExecHelper is Linux-only; elsewhere it always fails.
func ExecHelper() error { return errors.New("sandbox: " + HelperArg + " is only supported on linux") }

// HelperMain runs ExecHelper and exits with HelperFailedExit.
func HelperMain() {
	fmt.Fprintln(os.Stderr, "cvkeharness:", ExecHelper())
	os.Exit(HelperFailedExit)
}
