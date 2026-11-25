package config

import (
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// safefsUnguarded opens the descriptor-relative walker without the
// protected-path deny list. The config directory is itself on that list, so
// the guard that keeps tools out of it cannot apply to the loader that owns
// it. Ownership, mode and symlink rules are enforced by the callers instead.
func safefsUnguarded(refuseSymlinks bool) *safefs.FS {
	fsys, err := safefs.New(safefs.Options{Unguarded: true, RefuseSymlinks: refuseSymlinks})
	if err != nil {
		// Only reachable if the options above contradict each other.
		panic(fmt.Sprintf("config: unguarded safefs: %v", err))
	}
	return fsys
}

// CheckDirPermissions reports whether dir passes the same trust walk the
// loader applies: a real directory, owned by the current user, private, with
// a trusted ancestry. It exists for diagnostics (cvkeharness doctor).
func CheckDirPermissions(dir string) error {
	td, err := openTrustedDir(dir)
	if err != nil {
		return describeOpenError("directory", dir, err)
	}
	defer td.Close()
	if ownershipChecks {
		return checkPrivateDir("config directory", dir, td.info)
	}
	return nil
}

// CheckFilePermissions reports whether path is a regular, owner-only file
// reached through a trusted directory. It exists for diagnostics.
func CheckFilePermissions(path string) error {
	f, td, err := openTrustedFile(filepath.Clean(path), "file")
	if err != nil {
		return err
	}
	defer td.Close()
	defer f.Close()
	var fi fs.FileInfo
	if fi, err = f.Stat(); err != nil {
		return err
	}
	return checkConfigFileInfo(path, fi)
}

// NewResolver returns a secret_ref resolver that is not bound to a loaded
// config, for diagnostics that run before a config exists.
func NewResolver() *Resolver { return DefaultConfig().SecretResolver() }

// Policy returns the effective security policy, or the zero policy (which
// denies everything) when the selection does not resolve.
func (c *Config) Policy() securitypolicy.EffectivePolicy {
	p, _ := c.EffectiveSecurity()
	return p
}
