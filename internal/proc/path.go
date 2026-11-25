package proc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrNotFound is returned by LookPath when no trusted directory holds name.
var ErrNotFound = errors.New("proc: executable not found in trusted PATH")

// TrustedPath returns the fixed, ordered list of directories children
// search for executables: system directories first, then local and (on
// macOS) Homebrew prefixes. It never reflects the parent's PATH.
func TrustedPath() []string { return append([]string(nil), trustedPath()...) }

func trustedPathEnv() string {
	return strings.Join(trustedPath(), string(os.PathListSeparator))
}

// LookPath resolves name to an absolute executable path. A bare name is
// searched only in TrustedPath; a name with a separator must already be an
// absolute, clean path. The current directory is never consulted.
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
