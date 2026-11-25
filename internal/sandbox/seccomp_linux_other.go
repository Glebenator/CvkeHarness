//go:build linux && !amd64 && !arm64

package sandbox

// Outside the v2.0 support matrix there is no seccomp table: Tier A still
// runs under Landlock, Spec.Local is refused and Status warns.
var nativeArch *seccompArch
