//go:build !unix

package config

import (
	"fmt"
	"os"
)

// CheckDirPermissions verifies that dir exists and is a directory.
// Unix owner and 0700 mode checks are skipped on non-Unix platforms.
func CheckDirPermissions(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("config directory %s is not a directory", dir)
	}
	return nil
}

// CheckFilePermissions verifies that path exists and is a regular file.
// Unix owner and 0600 mode checks are skipped on non-Unix platforms.
func CheckFilePermissions(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("config file %s is not a regular file", path)
	}
	return nil
}

// checkSecretFilePerm verifies that path exists and is a regular file on
// non-Unix platforms.
func checkSecretFilePerm(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("secret file %s is not a regular file", path)
	}
	return nil
}

func checkOwner(_, _ string, _ os.FileInfo) error {
	return nil
}
