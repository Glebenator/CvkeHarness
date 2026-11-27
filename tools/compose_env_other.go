//go:build !unix

package tools

import (
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/safefs"
)

// openEnvAt is unix-only; compose_manage refuses other hosts before it
// reads anything.
func openEnvAt(*safefs.Dir, string, protected.Set) ([]byte, string, error) {
	return nil, "", safefs.ErrUnsupported
}
