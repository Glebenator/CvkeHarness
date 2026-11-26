//go:build unix

package doctor

import (
	"os"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

func detectHostPrivileges() HostPrivileges {
	privs := HostPrivileges{EUID: os.Geteuid()}
	groups, err := os.Getgroups()
	if err != nil {
		return privs
	}
	dockerGID := -1
	if g, err := user.LookupGroup("docker"); err == nil {
		if id, err := strconv.Atoi(g.Gid); err == nil {
			dockerGID = id
		}
	}
	for _, gid := range groups {
		if dockerGID >= 0 && gid == dockerGID {
			privs.InDockerGroup = true
			break
		}
		if g, err := user.LookupGroupId(strconv.Itoa(gid)); err == nil && g.Name == "docker" {
			privs.InDockerGroup = true
			break
		}
	}
	return privs
}

// probeContainerSocket reports whether path exists as a Unix domain socket and
// the current process has read/write access to connect to it.
func probeContainerSocket(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	return unix.Access(path, unix.R_OK|unix.W_OK) == nil
}
