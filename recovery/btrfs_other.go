//go:build !linux || (!amd64 && !arm64)

// Stubs native Btrfs subvolume and snapshot operations on unsupported platforms.

package recovery

import (
	"fmt"
	"os"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

func nativeSubvolume(*safefs.Dir) (SubvolumeIdentity, error) {
	return SubvolumeIdentity{}, fmt.Errorf("native Btrfs adapter requires Linux amd64/arm64")
}
func nativeFilesystem(*safefs.Dir) (string, error) {
	return "", fmt.Errorf("native Btrfs adapter requires Linux amd64/arm64")
}
func nativeNamespace(*safefs.Dir) (SnapshotNamespace, error) {
	return SnapshotNamespace{}, fmt.Errorf("native Btrfs adapter requires Linux amd64/arm64")
}
func nativeSnapshot(*safefs.Dir, *safefs.Dir, string, bool) error {
	return fmt.Errorf("native Btrfs adapter requires Linux amd64/arm64")
}
func nativeExchange(*safefs.Dir, string, *safefs.Dir, string) error {
	return fmt.Errorf("native Btrfs adapter requires Linux amd64/arm64")
}
func nativeSync(*safefs.Dir) error {
	return fmt.Errorf("native Btrfs adapter requires Linux amd64/arm64")
}
func nativeSameMount(*os.File, *os.File) error {
	return fmt.Errorf("native Btrfs adapter requires Linux amd64/arm64")
}
