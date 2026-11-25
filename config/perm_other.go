//go:build !unix

package config

import (
	"fmt"
	"io/fs"
	"os"
)

// ownershipChecks reports whether POSIX owner and mode rules apply. On
// Windows privacy relies on the per-user profile ACL; internal/safefs still
// refuses reparse points on every path.
const ownershipChecks = false

// currentUID mirrors the Unix test seam; os.Geteuid returns -1 here.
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

// checkHelperFile fails closed: without an ACL check nothing establishes
// who can replace a helper binary on Windows.
func checkHelperFile(path string, _ fs.FileInfo) error {
	return fmt.Errorf("%s cannot be verified on this platform (no owner/ACL check is implemented); use env:// or file:// instead of exec://", path)
}

func chmodVerifiedDir(string, fs.FileInfo, fs.FileMode) error { return nil }

func chmodOpenFile(*os.File, fs.FileMode) error { return nil }
