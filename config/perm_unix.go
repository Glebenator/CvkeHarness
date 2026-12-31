//go:build unix

// Checks Unix config, secret, and helper permissions and adjusts modes on verified files.

package config

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

const ownershipChecks = true

var currentUID = os.Geteuid

func statOwner(fi fs.FileInfo) (uint32, bool) {
	switch st := fi.Sys().(type) {
	case *syscall.Stat_t:
		return st.Uid, true
	case *unix.Stat_t:
		return st.Uid, true
	}
	return 0, false
}

func statIdentity(fi fs.FileInfo) (dev, ino uint64, ok bool) {
	switch st := fi.Sys().(type) {
	case *syscall.Stat_t:
		return uint64(st.Dev), uint64(st.Ino), true
	case *unix.Stat_t:
		return uint64(st.Dev), uint64(st.Ino), true
	}
	return 0, 0, false
}

func sameFileInfo(a, b fs.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	if os.SameFile(a, b) {
		return true
	}
	ad, ai, ok1 := statIdentity(a)
	bd, bi, ok2 := statIdentity(b)
	return ok1 && ok2 && ad == bd && ai == bi
}

func checkAncestorDir(path string, fi fs.FileInfo) error {
	uid, ok := statOwner(fi)
	if !ok {
		return taggedError{sentinel: ErrDirOwner, msg: fmt.Sprintf("directory %s: unable to verify its owner", path)}
	}
	me := uint32(currentUID())
	if uid != 0 && uid != me {
		return taggedError{sentinel: ErrDirOwner, msg: fmt.Sprintf("directory %s is owned by uid %d, not by you (uid %d) or root; %s — move it under a directory you own", path, uid, me, untrustedAncestorHint)}
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return taggedError{sentinel: ErrDirWritable, msg: fmt.Sprintf("directory %s is writable by group or others (mode %04o); %s — fix with: chmod go-w %s, or move it somewhere private", path, perm|stickyBits(fi), untrustedAncestorHint, path)}
	}
	return nil
}

func stickyBits(fi fs.FileInfo) fs.FileMode {
	if fi.Mode()&fs.ModeSticky != 0 {
		return 0o1000
	}
	return 0
}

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

func checkPrivateDir(kind, path string, fi fs.FileInfo) error {
	if err := checkOwner(kind, path, fi); err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		return fmt.Errorf("%s %s has permissions %04o, expected 0700; fix with: chmod 700 %s", kind, path, perm, path)
	}
	return nil
}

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

func chmodOpenDir(d *safefs.Dir, mode fs.FileMode) error {
	return d.WithHandle(func(fd uintptr) error {
		return unix.Fchmod(int(fd), uint32(mode.Perm()))
	})
}
