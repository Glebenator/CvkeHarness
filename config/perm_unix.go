//go:build unix

package config

import (
	"fmt"
	"os"
	"syscall"
)

// currentUID is a test seam so unit tests can simulate wrong-owner files
// without requiring root privileges.
var currentUID = os.Geteuid

// CheckDirPermissions verifies that dir is an owner-owned, non-symlink
// directory with mode 0700.
func CheckDirPermissions(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("config directory %s must be a real directory, not a symlink; replace it with a real directory owned by you (mode 0700)", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("config directory %s is not a directory", dir)
	}
	if err := checkOwner("config directory", dir, fi); err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		return fmt.Errorf("config directory %s has permissions %04o, expected 0700; fix with: chmod 700 %s", dir, perm, dir)
	}
	return nil
}

// CheckFilePermissions verifies that path is an owner-owned, non-symlink
// regular file with mode 0600.
func CheckFilePermissions(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("config file %s must be a regular file, not a symlink; replace it with a real file owned by you (mode 0600)", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("config file %s is not a regular file", path)
	}
	if err := checkOwner("config file", path, fi); err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		return fmt.Errorf("config file %s has permissions %04o, expected 0600; fix with: chmod 600 %s", path, perm, path)
	}
	return nil
}

// checkSecretFilePerm verifies a file:// secret target is a regular file owned
// by the current user with owner-only, non-executable permissions (0600 or 0400,
// compatible with systemd LoadCredential=).
func checkSecretFilePerm(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("secret file %s is not a regular file", path)
	}
	if err := checkOwner("secret file", path, fi); err != nil {
		return err
	}
	perm := fi.Mode().Perm()
	if perm&0o177 != 0 || perm&0o400 == 0 {
		return fmt.Errorf("secret file %s has permissions %04o, expected 0600 or 0400 (owner-only, non-executable); fix with: chmod 600 %s", path, perm, path)
	}
	return nil
}

func checkOwner(kind, path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s %s: unable to verify file owner", kind, path)
	}
	wantUID := currentUID()
	if uint64(st.Uid) != uint64(wantUID) {
		return fmt.Errorf("%s %s is owned by uid %d, expected uid %d; fix ownership with: chown %d %s", kind, path, st.Uid, wantUID, wantUID, path)
	}
	return nil
}
