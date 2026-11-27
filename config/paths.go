// Locates the configuration directory and builds the path to the config file.

package config

import (
	"fmt"
	"path/filepath"

	"github.com/glebenator/cvkeharness/internal/osroot"
)

const (
	DirName  = ".cvkeharness"
	FileName = "config.yaml"
)

func Dir() (string, error) {
	home, err := osroot.Home()
	if err != nil {
		return "", fmt.Errorf("locate home directory: %w", err)
	}
	return filepath.Join(home, DirName), nil
}

func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return PathIn(dir), nil
}

func PathIn(dir string) string {
	return filepath.Join(dir, FileName)
}
