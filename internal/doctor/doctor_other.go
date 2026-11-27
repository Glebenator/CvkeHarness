//go:build !unix

// Provides fallback privilege and container-socket probes for non-Unix platforms.

package doctor

func detectHostPrivileges() HostPrivileges {
	return HostPrivileges{EUID: -1}
}

func probeContainerSocket(_ string) bool {
	return false
}
