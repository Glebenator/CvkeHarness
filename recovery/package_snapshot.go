package recovery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

// RootSnapshotAvailable reports whether the active root is a writable Btrfs
// subvolume and recovery state is on the same filesystem.
func (e *Engine) RootSnapshotAvailable() bool {
	root, err := e.openSnapshotRoot()
	if err != nil {
		return false
	}
	root.Close()
	return true
}

func (e *Engine) openSnapshotRoot() (*safefs.Dir, error) {
	root, err := openDirectory("/")
	if err != nil {
		return nil, err
	}
	id, err := nativeSubvolume(root)
	if err == nil && !id.ReadOnly {
		var base *safefs.Dir
		base, err = openDirectory(filepath.Dir(e.assets))
		if err == nil {
			defer base.Close()
			fs, err := nativeFilesystem(base)
			if err == nil && fs == id.Filesystem {
				return root, nil
			}
		}
	}
	root.Close()
	return nil, fmt.Errorf("snapshot unavailable: a writable Btrfs root subvolume and same-filesystem recovery store are required")
}

// Snapshot creates a read-only pre-package snapshot in the private recovery
// store and returns its path. Root restoration is an operator operation.
func (e *Engine) Snapshot(ctx context.Context, _ string) (string, error) {
	unlock, err := e.locked()
	if err != nil {
		return "", err
	}
	defer unlock()
	if err := e.fresh(); err != nil {
		return "", err
	}
	if err := e.noArmedSSH(ctx); err != nil {
		return "", err
	}
	source, err := e.openSnapshotRoot()
	if err != nil {
		return "", err
	}
	defer source.Close()
	private, err := e.privateRoot()
	if err != nil {
		return "", err
	}
	defer private.Close()
	parent, err := childPrivateDirectory(private, "package-snapshots", true)
	if err != nil {
		return "", err
	}
	defer parent.Close()
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// Use a locally generated name even if a caller supplies a label.
	name := "package-" + hex.EncodeToString(id)
	if err := nativeSnapshot(source, parent, name, true); err != nil {
		return "", err
	}
	return filepath.Join(e.assets, "package-snapshots", name), nil
}
