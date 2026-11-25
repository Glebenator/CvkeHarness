//go:build unix

package config

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// ownershipChecks reports whether POSIX owner and mode rules apply.
const ownershipChecks = true

// currentUID is a test seam so unit tests can simulate wrong-owner files
// without requiring root privileges.
var currentUID = os.Geteuid

// statOwner returns the owner uid recorded in fi, which may come from
// package os (fstat) or from internal/safefs (fstatat).
func statOwner(fi fs.FileInfo) (uint32, bool) {
	switch st := fi.Sys().(type) {
	case *syscall.Stat_t:
		return st.Uid, true
	case *unix.Stat_t:
		return st.Uid, true
	}
	return 0, false
}

// statIdentity returns fi's device and inode.
func statIdentity(fi fs.FileInfo) (dev, ino uint64, ok bool) {
	switch st := fi.Sys().(type) {
	case *syscall.Stat_t:
		return uint64(st.Dev), uint64(st.Ino), true
	case *unix.Stat_t:
		return uint64(st.Dev), uint64(st.Ino), true
	}
	return 0, 0, false
}

// checkAncestorDir applies the ancestor trust rule (see trust.go).
func checkAncestorDir(path string, fi fs.FileInfo) error {
	uid, ok := statOwner(fi)
	if !ok {
		return fmt.Errorf("directory %s: unable to verify its owner", path)
	}
	me := uint32(currentUID())
	if uid != 0 && uid != me {
		return fmt.Errorf("directory %s is owned by uid %d, not by you (uid %d) or root; %s — move it under a directory you own", path, uid, me, untrustedAncestorHint)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("directory %s is writable by group or others (mode %04o); %s — fix with: chmod go-w %s, or move it somewhere private", path, perm|stickyBits(fi), untrustedAncestorHint, path)
	}
	return nil
}

func stickyBits(fi fs.FileInfo) fs.FileMode {
	if fi.Mode()&fs.ModeSticky != 0 {
		return 0o1000
	}
	return 0
}

// checkOwner requires fi to be owned by the current uid.
func checkOwner(kind, path string, fi fs.FileInfo) error {
	uid, ok := statOwner(fi)
	if !ok {
		return fmt.Errorf("%s %s: unable to verify its owner", kind, path)
	}
	want := currentUID()
	if uint64(uid) != uint64(want) {
		return fmt.Errorf("%s %s is owned by uid %d, expected uid %d; fix ownership with: chown %d %s", kind, path, uid, want, want, path)
	}
	return nil
}

// checkPrivateDir requires an owner-owned directory with mode 0700.
func checkPrivateDir(kind, path string, fi fs.FileInfo) error {
	if err := checkOwner(kind, path, fi); err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		return fmt.Errorf("%s %s has permissions %04o, expected 0700; fix with: chmod 700 %s", kind, path, perm, path)
	}
	return nil
}

// checkConfigFileInfo requires an owner-owned regular file with mode 0600.
// fi must describe the opened descriptor (fstat).
func checkConfigFileInfo(path string, fi fs.FileInfo) error {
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

// checkSecretFileInfo applies the file:// rule to the opened descriptor's
// fstat: owner-only 0600/0400 for ordinary files; root- or owner-owned
// 0400/0440 inside the service's verified systemd credentials directory.
func checkSecretFileInfo(path string, fi fs.FileInfo, inCredentialsDir bool) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("secret file %s is not a regular file", path)
	}
	uid, ok := statOwner(fi)
	if !ok {
		return fmt.Errorf("secret file %s: unable to verify its owner", path)
	}
	return checkSecretOwnerMode(path, uid, fi.Mode().Perm(), currentUID(), inCredentialsDir)
}

func checkSecretOwnerMode(path string, uid uint32, perm fs.FileMode, me int, inCredentialsDir bool) error {
	mine := uint64(uid) == uint64(me)
	if inCredentialsDir {
		if (uid == 0 || mine) && (perm == 0o400 || perm == 0o440 || (mine && perm == 0o600)) {
			return nil
		}
		return fmt.Errorf("secret file %s in the systemd credentials directory has owner uid %d and mode %04o; expected owner root or uid %d with mode 0400 or 0440 (as LoadCredential= creates them)", path, uid, perm, me)
	}
	if !mine {
		return fmt.Errorf("secret file %s is owned by uid %d, expected uid %d; fix ownership with: chown %d %s", path, uid, me, me, path)
	}
	if perm != 0o600 && perm != 0o400 {
		return fmt.Errorf("secret file %s has permissions %04o, expected 0600 or 0400 (owner-only, non-executable); fix with: chmod 600 %s", path, perm, path)
	}
	return nil
}

// checkHelperFile applies the exec:// trust rule to a helper that is not
// SystemOwned: a regular file owned by you or root that nobody else can
// write. Its directories are checked separately with the ancestor rule.
func checkHelperFile(path string, fi fs.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	uid, ok := statOwner(fi)
	if !ok {
		return fmt.Errorf("%s: unable to verify its owner", path)
	}
	me := uint32(currentUID())
	if uid != 0 && uid != me {
		return fmt.Errorf("%s is owned by uid %d, not by you (uid %d) or root", path, uid, me)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %04o); fix with: chmod go-w %s", path, perm, path)
	}
	return nil
}

// chmodVerifiedDir sets mode on the directory at path, which must be the
// directory want describes (checked through a no-follow descriptor, so a
// swapped-in symlink is never chmodded). The caller has already verified
// path's ancestors.
func chmodVerifiedDir(path string, want fs.FileInfo, mode fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	got, err := f.Stat()
	if err != nil {
		return err
	}
	wd, wi, ok1 := statIdentity(want)
	gd, gi, ok2 := statIdentity(got)
	if !ok1 || !ok2 || wd != gd || wi != gi {
		return fmt.Errorf("%s changed while it was being verified; retry", path)
	}
	return f.Chmod(mode)
}

// chmodOpenFile sets mode through an open descriptor (fchmod).
func chmodOpenFile(f *os.File, mode fs.FileMode) error { return f.Chmod(mode) }
