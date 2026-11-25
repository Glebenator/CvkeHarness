package sandbox

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Raw Landlock (Documentation/userspace-api/landlock.rst). No libc, no cgo:
// three syscalls through x/sys/unix.

// landlockABI probes the running kernel with
// landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION). Kernel
// version strings are never consulted: distributions backport and disable.
func landlockABI() (int, error) {
	r, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		switch errno {
		case unix.ENOSYS:
			return 0, errors.New("kernel built without Landlock (CONFIG_SECURITY_LANDLOCK)")
		case unix.EOPNOTSUPP:
			return 0, errors.New("Landlock disabled at boot (add landlock to the lsm= kernel parameter)")
		case unix.EPERM:
			return 0, errors.New("Landlock syscalls blocked (container seccomp profile?)")
		}
		return 0, fmt.Errorf("Landlock probe: %w", errno)
	}
	return int(r), nil
}

// Landlock rights known to this build. A right the running ABI does not know
// is masked out of both the handled set and every rule (EINVAL otherwise).
const (
	llFSv1 = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM
	// Rights that may appear in a rule on a non-directory.
	llFileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE |
		unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
)

// abiRights returns the filesystem, network and scope bits ABI abi handles:
// v1 base fs rights, v2 REFER, v3 TRUNCATE, v4 TCP bind/connect, v5
// IOCTL_DEV, v6 abstract-socket and signal scopes. v7+ add only logging
// controls and later rights this build does not know stay unhandled.
func abiRights(abi int) (fsRights, netRights, scoped uint64) {
	if abi < 1 {
		return 0, 0, 0
	}
	fsRights = llFSv1
	if abi >= 2 {
		fsRights |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		fsRights |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 4 {
		netRights = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	}
	if abi >= 5 {
		fsRights |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	if abi >= 6 {
		scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	return fsRights, netRights, scoped
}

// rulesetAttrSize is the struct landlock_ruleset_attr size ABI abi knows
// (handled_access_fs; + handled_access_net in v4; + scoped in v6).
func rulesetAttrSize(abi int) uintptr {
	switch {
	case abi >= 6:
		return 24
	case abi >= 4:
		return 16
	}
	return 8
}

// landlockAccess maps a grant class to Landlock rights for a directory or a
// file rule, masked to the handled set.
func landlockAccess(a access, isDir bool, handled uint64) uint64 {
	var m uint64
	if a&accRead != 0 {
		m |= unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	}
	if a&accList != 0 {
		m |= unix.LANDLOCK_ACCESS_FS_READ_DIR
	}
	if a&accExec != 0 {
		m |= unix.LANDLOCK_ACCESS_FS_EXECUTE
	}
	if a&accWrite != 0 {
		m |= unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE |
			unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
			unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG |
			unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
			unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_REFER
	}
	if a&accDev != 0 {
		m |= unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE |
			unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	if !isDir {
		m &= llFileRights
	}
	return m & handled
}

// restrictSelf builds a ruleset from grants and enforces it on the calling
// thread. With local set it also handles TCP bind/connect (ABI >= 4) with
// no rule, denying both. The caller must hold runtime.LockOSThread and have
// set no_new_privs.
func restrictSelf(abi int, grants []grant, local bool) error {
	fsRights, netRights, scoped := abiRights(abi)
	attr := unix.LandlockRulesetAttr{Access_fs: fsRights, Scoped: scoped}
	if local {
		attr.Access_net = netRights
	}
	r, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)), rulesetAttrSize(abi), 0)
	runtime.KeepAlive(&attr)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	ruleset := int(r)
	defer unix.Close(ruleset)
	for _, g := range grants {
		if err := addPathRule(ruleset, g, fsRights); err != nil {
			return err
		}
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(ruleset), 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

// addPathRule opens g.Path with O_PATH|O_NOFOLLOW and adds a path-beneath
// rule for it. The planner (parent process) resolved g.Path to a real path;
// the opened inode is re-checked through /proc/self/fd so a path that moved
// or became a symlink since planning fails closed instead of granting
// whatever now sits there. A path that vanished grants nothing.
func addPathRule(ruleset int, g grant, handled uint64) error {
	fd, err := unix.Open(g.Path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open %s: %w", g.Path, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat %s: %w", g.Path, err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return nil
	}
	if real, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd)); err != nil || real != g.Path {
		return fmt.Errorf("%s changed since planning (now %q, %v)", g.Path, real, err)
	}
	acc := landlockAccess(g.Access, st.Mode&unix.S_IFMT == unix.S_IFDIR, handled)
	if acc == 0 {
		return nil
	}
	attr := unix.LandlockPathBeneathAttr{Allowed_access: acc, Parent_fd: int32(fd)}
	_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset),
		unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	runtime.KeepAlive(&attr)
	if errno != 0 {
		return fmt.Errorf("landlock_add_rule %s: %w", g.Path, errno)
	}
	return nil
}
