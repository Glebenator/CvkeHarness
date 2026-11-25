package safefs

import (
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// searchFlags opens intermediate directories with O_PATH, which needs only
// search permission (like the kernel's own walk) and grants no read access.
const searchFlags = unix.O_PATH

// pseudoMagic lists kernel pseudo-filesystems whose files are interfaces to
// kernel state rather than stored data. devtmpfs reports tmpfs's magic; its
// device nodes are refused by type instead.
var pseudoMagic = map[uint32]string{
	uint32(unix.PROC_SUPER_MAGIC):    "procfs",
	uint32(unix.SYSFS_MAGIC):         "sysfs",
	uint32(unix.DEBUGFS_MAGIC):       "debugfs",
	uint32(unix.TRACEFS_MAGIC):       "tracefs",
	uint32(unix.SECURITYFS_MAGIC):    "securityfs",
	uint32(unix.CGROUP_SUPER_MAGIC):  "cgroupfs",
	uint32(unix.CGROUP2_SUPER_MAGIC): "cgroup2fs",
	uint32(unix.BPF_FS_MAGIC):        "bpffs",
	uint32(unix.PSTOREFS_MAGIC):      "pstorefs",
	uint32(unix.EFIVARFS_MAGIC):      "efivarfs",
	uint32(unix.SELINUX_MAGIC):       "selinuxfs",
	uint32(unix.SMACK_MAGIC):         "smackfs",
	uint32(unix.BINFMTFS_MAGIC):      "binfmt_misc",
	uint32(unix.NSFS_MAGIC):          "nsfs",
	uint32(unix.DEVPTS_SUPER_MAGIC):  "devpts",
	uint32(unix.DEVMEM_MAGIC):        "devmem",
	uint32(unix.ANON_INODE_FS_MAGIC): "anon_inodefs",
	uint32(unix.SOCKFS_MAGIC):        "sockfs",
	uint32(unix.PIPEFS_MAGIC):        "pipefs",
	0x62656570:                       "configfs",
	0x65735543:                       "fusectl",
	0x19800202:                       "mqueue",
}

func pseudoFS(sfs *unix.Statfs_t) (string, bool) {
	name, ok := pseudoMagic[uint32(sfs.Type)]
	return name, ok
}

// handlePath is the kernel's path for fd (readlink /proc/self/fd/N); false
// when procfs is not mounted or the file is no longer reachable by name.
func handlePath(fd int) (string, bool) {
	buf := make([]byte, 4096)
	n, err := unix.Readlink("/proc/self/fd/"+strconv.Itoa(fd), buf)
	if err != nil || n <= 0 || n >= len(buf) {
		return "", false
	}
	p := string(buf[:n])
	if !strings.HasPrefix(p, "/") || strings.HasSuffix(p, " (deleted)") {
		return "", false
	}
	return p, true
}
