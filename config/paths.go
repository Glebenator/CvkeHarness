package config

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	// DirName is the operator state and config directory under the home dir.
	DirName = ".cvkeharness"
	// FileName is the operator configuration file inside DirName.
	FileName = "config.yaml"
	// SecretsDirName is the directory holding 0600 file:// secret files.
	SecretsDirName = "secrets"
)

// Dir returns the absolute path of ~/.cvkeharness. It does not create it.
func Dir() (string, error) {
	home, err := os.UserHomeDir()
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

// SecretsDir returns the absolute path of ~/.cvkeharness/secrets.
func SecretsDir() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return SecretsDirIn(dir), nil
}

// PathIn returns the config.yaml path inside dir.
func PathIn(dir string) string {
	return filepath.Join(dir, FileName)
}

// SecretsDirIn returns the secrets directory path inside dir.
func SecretsDirIn(dir string) string {
	return filepath.Join(dir, SecretsDirName)
}
