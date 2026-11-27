package config

import (
	"fmt"
	"path/filepath"

	"github.com/glebenator/cvkeharness/internal/osroot"
)

const (
	// DirName is the operator state and config directory under the home dir.
	DirName = ".cvkeharness"
	// FileName is the operator configuration file inside DirName.
	FileName = "config.yaml"
)

// Dir returns the absolute path of ~/.cvkeharness. It does not create it.
func Dir() (string, error) {
	home, err := osroot.Home()
	if err != nil {
		return "", fmt.Errorf("locate home directory: %w", err)
	}
	return filepath.Join(home, DirName), nil
}

// Path returns the absolute path of ~/.cvkeharness/config.yaml.
func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return PathIn(dir), nil
}

// PathIn returns the config.yaml path inside dir.
func PathIn(dir string) string {
	return filepath.Join(dir, FileName)
}
