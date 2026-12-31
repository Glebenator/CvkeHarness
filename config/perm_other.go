//go:build !unix

// Supplies file and directory permission checks for non-Unix platforms.

package config

import (
	"fmt"
	"io/fs"
	"os"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

const ownershipChecks = false

var currentUID = os.Geteuid

func checkAncestorDir(string, fs.FileInfo) error { return nil }

func checkOwner(string, string, fs.FileInfo) error { return nil }

func checkPrivateDir(string, string, fs.FileInfo) error { return nil }

func checkConfigFileInfo(path string, fi fs.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("config file %s is not a regular file", path)
	}
	return nil
}

func checkSecretFileInfo(path string, fi fs.FileInfo, _ bool) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("secret file %s is not a regular file", path)
	}
	return nil
}

func checkHelperFile(path string, _ fs.FileInfo) error {
	return fmt.Errorf("%s cannot be verified on this platform (no owner/ACL check is implemented); use env:// instead of exec://", path)
}

func sameFileInfo(a, b fs.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b)
}

func chmodVerifiedDir(string, fs.FileInfo, fs.FileMode) error { return nil }

func chmodOpenDir(*safefs.Dir, fs.FileMode) error { return nil }
