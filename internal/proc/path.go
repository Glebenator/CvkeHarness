package proc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrNotFound is returned by LookPath and Resolve when no trusted
// directory holds name.
var ErrNotFound = errors.New("proc: executable not found in trusted PATH")

// TrustedPath returns the fixed, ordered list of directories children
// search for executables: system directories first, then local and (on
// macOS) Homebrew prefixes. It never reflects the parent's PATH.
//
// A fixed order is not trust: /usr/local and the Homebrew prefixes are
// usually writable by the operator's account. Resolve reports whether a
// resolved executable is SystemOwned.
func TrustedPath() []string { return append([]string(nil), trustedPath()...) }

func trustedPathEnv() string {
	return strings.Join(trustedPath(), string(os.PathListSeparator))
}

// Resolved is the outcome of Resolve.
type Resolved struct {
	// Path is the executable as found: TrustedPath dir + name, or the
	// absolute path given. It may be a symlink.
	Path string
	// RealPath is Path with every symlink evaluated.
	RealPath string
	// SystemOwned is true only when RealPath and every directory above it
	// are owned by the platform's system owner (root on Unix) and are not
	// group- or other-writable, i.e. nobody but the system administrator
	// can have planted or can replace what runs. It is always false on
	// Windows, where the ACL-based verdict is not implemented (fail closed).
	SystemOwned bool
}

// Resolve resolves name like LookPath and adds a trust verdict. A bare name
// is searched only in TrustedPath; an absolute, clean path outside it is
// accepted and judged the same way.
//
// Policy for callers (the S1-09 shell classifier): auto-allowed
// (unprompted) execution must require SystemOwned, or run under Tier A
// confinement. When relying on SystemOwned, exec RealPath rather than Path,
// so a symlink in a writable directory cannot be re-pointed between the
// check and the exec.
func Resolve(name string) (Resolved, error) {
	path, err := LookPath(name)
	if err != nil {
		return Resolved{}, err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return Resolved{}, fmt.Errorf("proc: resolve %s: %w", path, err)
	}
	if real, err = filepath.Abs(real); err != nil {
		return Resolved{}, fmt.Errorf("proc: resolve %s: %w", path, err)
	}
	return Resolved{Path: path, RealPath: real, SystemOwned: systemOwned(real)}, nil
}

// LookPath resolves name to an absolute executable path. A bare name is
// searched only in TrustedPath; a name with a separator must already be an
// absolute, clean path. The current directory is never consulted.
//
// LookPath fixes the search order but establishes no trust in the result;
// it is meant for Tier B (human-approved) commands. Anything that runs
// without a prompt must use Resolve and its SystemOwned verdict.
func LookPath(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("%w: empty name", ErrNotFound)
	}
	if strings.ContainsRune(name, '/') || strings.ContainsRune(name, filepath.Separator) {
		if !filepath.IsAbs(name) || filepath.Clean(name) != name {
			return "", fmt.Errorf("proc: %q must be a bare name or a clean absolute path", name)
		}
		for _, c := range candidates(name) {
			if isExecutable(c) {
				return c, nil
			}
		}
		return "", fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	for _, dir := range trustedPath() {
		for _, c := range candidates(filepath.Join(dir, name)) {
			if isExecutable(c) {
				return c, nil
			}
		}
	}
	return "", fmt.Errorf("%w: %s", ErrNotFound, name)
}
