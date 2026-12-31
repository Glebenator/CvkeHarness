//go:build linux && !amd64 && !arm64

// Disables seccomp filter installation on Linux architectures other than amd64 and arm64.

package sandbox

var nativeArch *seccompArch
