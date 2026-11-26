//go:build !unix

package doctor

func detectHostPrivileges() HostPrivileges {
	return HostPrivileges{EUID: -1}
}

func probeContainerSocket(_ string) bool {
	return false
}
