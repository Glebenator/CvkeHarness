// Package osroot returns the operator's home and temporary directories in
// one canonical spelling. The classifier compares paths against these
// roots lexically, so an uncleaned spelling ($HOME with a trailing slash,
// a TMPDIR with "//") would weaken every home and temp rule: "ls -a ~"
// would stop being a home-root read and "rm -rf ~" would lose its
// critical-path effect.
package osroot

import (
	"errors"
	"os"
	"path/filepath"
)

// Home returns os.UserHomeDir cleaned; a relative home is an error.
func Home() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return Abs(home)
}

// Abs returns p cleaned, or an error when it is not absolute.
func Abs(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", errors.New("not an absolute path: " + p)
	}
	return filepath.Clean(p), nil
}

// TempDir returns os.TempDir cleaned.
func TempDir() string { return filepath.Clean(os.TempDir()) }
