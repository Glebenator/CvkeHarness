package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// DirName is the operator state and config directory under the home dir.
const DirName = ".cvkeharness"

// Dir returns the absolute path of ~/.cvkeharness. It does not create it.
func Dir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate home directory: %w", err)
	}
	return filepath.Join(home, DirName), nil
}
