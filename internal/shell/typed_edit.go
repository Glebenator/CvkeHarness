// Tells which file changes by a typed tool stay inside the limits of the project sandbox.

package shell

import (
	"path/filepath"
	"runtime"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func PlainProjectEdit(effects []sp.Effect, opts Options) bool {
	root, ok := realPath(opts.Dir)
	if !ok || len(effects) == 0 || !ProjectRootAllowed(opts.Dir, opts.Home) {
		return false
	}
	a := Assessment{facts: routeFacts{goos: runtime.GOOS}}
	for _, e := range effects {
		if !filesystemChange(e.Setting) || !filepath.IsAbs(e.Target) {
			return false
		}
		real, ok := realPath(e.Target)
		if !ok || !a.within(real, root) || a.within(root, real) {
			return false
		}
		for _, name := range []string{filepath.Clean(e.Target), real} {
			if startupPath(name) || deniedPath(name, opts, true) {
				return false
			}
		}
	}
	return true
}
