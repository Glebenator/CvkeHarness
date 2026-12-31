// Package osroot returns cleaned, absolute paths for the user home and temporary directories.
package osroot

import (
	"errors"
	"os"
	"path/filepath"
)

func Home() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return Abs(home)
}

func Abs(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", errors.New("not an absolute path: " + p)
	}
	return filepath.Clean(p), nil
}

func TempDir() string { return filepath.Clean(os.TempDir()) }
