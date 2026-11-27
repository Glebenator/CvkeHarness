// Exposes permission checks and secret resolver construction for readiness diagnostics.

package config

import (
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

func safefsUnguarded(refuseSymlinks bool) *safefs.FS {
	fsys, err := safefs.New(safefs.Options{Unguarded: true, RefuseSymlinks: refuseSymlinks})
	if err != nil {
		panic(fmt.Sprintf("config: unguarded safefs: %v", err))
	}
	return fsys
}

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

func NewResolver() *Resolver { return DefaultConfig().SecretResolver() }
