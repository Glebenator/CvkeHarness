//go:build !linux && !darwin

// Stubs snapshot tree inventory, artifact opening, and capacity checks on non-Unix platforms.

package recovery

import (
	"context"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

func snapshotInventory(context.Context, *safefs.Dir, SnapshotTarget) (SnapshotInventory, error) {
	return SnapshotInventory{}, ErrUnsupportedPlatform
}
func openSnapshotArtifact(*safefs.Dir, string) (*safefs.Dir, SubvolumeIdentity, error) {
	return nil, SubvolumeIdentity{}, ErrUnsupportedPlatform
}
func (e *Engine) checkSnapshotCapacity(context.Context, *Operation, *safefs.Dir) error {
	return ErrUnsupportedPlatform
}
