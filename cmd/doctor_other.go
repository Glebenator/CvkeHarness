//go:build !unix

package cmd

func detectHostPrivileges() HostPrivileges {
	return HostPrivileges{EUID: -1}
}

func probeContainerSocket(_ string) bool {
	return false
}
