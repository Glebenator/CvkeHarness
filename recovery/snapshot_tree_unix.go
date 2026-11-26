//go:build linux || darwin

package recovery

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/glebenator/cvkeharness/internal/safefs"
	"golang.org/x/sys/unix"
)

// Inventory stays bounded and never follows a symlink or crosses a nested
// subvolume/mount. The first backend supports regular files/directories with
// the same explicit metadata boundary as file recovery. Native snapshots are
// atomic, but this precondition inventory is not application quiescence.
func snapshotInventory(ctx context.Context, root *safefs.Dir, cfg SnapshotTarget) (SnapshotInventory, error) {
	// List the root through a private descriptor so repeated inventories of
	// the same handle each start at the first entry.
	fd, err := unix.Openat(dirFD(root), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return SnapshotInventory{}, err
	}
	listing := os.NewFile(uintptr(fd), root.RealPath())
	defer listing.Close()
	rootDevice, _, err := dirIdentity(root)
	if err != nil {
		return SnapshotInventory{}, err
	}
	type node struct {
		Path              string
		Directory         bool
		Mode, UID, GID    uint32
		ModifiedNS, Bytes int64
		Hash              string
	}
	var nodes []node
	var total int64
	var walk func(*safefs.Dir, *os.File, string, int) error
	walk = func(dir *safefs.Dir, list *os.File, relative string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > 64 || len(nodes) >= cfg.MaxEntries {
			return fmt.Errorf("snapshot entry/depth budget exceeded")
		}
		i, err := dir.File().Stat()
		if err != nil {
			return err
		}
		st := i.Sys().(*syscall.Stat_t)
		if uint64(st.Dev) != rootDevice || relative != "." && st.Ino == 256 {
			return fmt.Errorf("nested subvolume or mount is outside snapshot coverage")
		}
		if relative != "." {
			if err := nativeSameMount(dir.File(), root.File()); err != nil {
				return fmt.Errorf("nested mount is outside snapshot coverage: %w", err)
			}
		}
		if i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return fmt.Errorf("snapshot directory has unsupported special mode bits")
		}
		if err = checkExtendedMetadata(dirFD(dir)); err != nil {
			return err
		}
		nodes = append(nodes, node{Path: relative, Directory: true, Mode: uint32(i.Mode().Perm()), UID: st.Uid, GID: st.Gid, ModifiedNS: i.ModTime().UnixNano()})
		for {
			entries, readErr := list.ReadDir(128)
			for _, entry := range entries {
				if err := ctx.Err(); err != nil {
					return err
				}
				if len(nodes) >= cfg.MaxEntries {
					return fmt.Errorf("snapshot entry budget exceeded")
				}
				name := entry.Name()
				path := filepath.Join(relative, name)
				if err := protectedSnapshotEntry(filepath.Join(cfg.Path, path)); err != nil {
					return err
				}
				if entry.IsDir() {
					child, err := dir.OpenDir(name)
					if err != nil {
						return err
					}
					err = walk(child, child.File(), path, depth+1)
					child.Close()
					if err != nil {
						return err
					}
					continue
				}
				// Symlinks, devices, FIFOs, sockets and hard-linked files are
				// refused by the walk. Same-filesystem file bind mounts retain
				// st_dev; compare the kernel mount identity as well as the
				// regular-file fingerprint.
				file, err := dir.OpenFile(name)
				if err != nil {
					return err
				}
				err = nativeSameMount(file.File, root.File())
				if err != nil {
					file.Close()
					return fmt.Errorf("mounted file is outside snapshot coverage: %w", err)
				}
				fp, _, err := fingerprintFile(file.File, min(cfg.MaxLogicalBytes-total, 64<<20))
				file.Close()
				if err != nil {
					return err
				}
				if fp.Device != rootDevice {
					return fmt.Errorf("snapshot file changed or crosses a mount")
				}
				total += fp.Bytes
				nodes = append(nodes, node{Path: path, Mode: fp.Mode, UID: fp.UID, GID: fp.GID, ModifiedNS: fp.ModifiedNS, Bytes: fp.Bytes, Hash: fp.SHA256})
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				return readErr
			}
		}
		return nil
	}
	if err = walk(root, listing, ".", 0); err != nil {
		return SnapshotInventory{}, err
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Path < nodes[j].Path })
	b, err := json.Marshal(nodes)
	if err != nil {
		return SnapshotInventory{}, err
	}
	return SnapshotInventory{Entries: len(nodes), LogicalBytes: total, Digest: sum(b)}, nil
}

func openSnapshotArtifact(parent *safefs.Dir, name string) (*safefs.Dir, SubvolumeIdentity, error) {
	if filepath.Base(name) != name || name == "." || name == ".." || len(name) > 255 {
		return nil, SubvolumeIdentity{}, fmt.Errorf("invalid snapshot artifact name")
	}
	d, err := parent.OpenDir(name)
	if err != nil {
		return nil, SubvolumeIdentity{}, err
	}
	id, err := nativeSubvolume(d)
	if err != nil {
		d.Close()
		return nil, id, err
	}
	return d, id, nil
}

func (e *Engine) checkSnapshotCapacity(ctx context.Context, op *Operation, dir *safefs.Dir) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(dirFD(dir), &fs); err != nil {
		return err
	}
	available, err := checkedProduct(uint64(fs.Bavail), uint64(fs.Bsize))
	if err != nil {
		return err
	}
	p := op.Plan.Snapshot
	metadata, err := checkedProduct(uint64(max(p.Before.Entries, p.Desired.Entries)), 16<<10)
	if err != nil {
		return err
	}
	// A conservative logical-copy allowance plus metadata floor; snapshots
	// share extents, but later CoW writes and metadata exhaustion still need
	// space. This is never described as a reservation or an external backup.
	required := max(p.Before.LogicalBytes, p.Desired.LogicalBytes) + metadata + (8 << 20)
	reserve := max(e.limits.MinFreeBytes, op.Plan.Limits.MinFreeBytes)
	dev, _, err := dirIdentity(dir)
	if err != nil {
		return err
	}
	passed := available >= reserve && required <= available-reserve
	evidence := CapacityEvidence{Passed: passed, Filesystems: []FilesystemCapacity{{Path: p.Config.Store, Device: dev, AvailableBytes: available, RequiredBytes: required, ReserveBytes: reserve, BlockBytes: int64(fs.Bsize)}}}
	b, _ := json.Marshal(evidence)
	check, err := e.journal.recordCheck(ctx, op.OperationRecord, "snapshot_capacity", b)
	if err != nil {
		return err
	}
	op.Checks = append(op.Checks, check)
	if !passed {
		return fmt.Errorf("insufficient Btrfs capacity for snapshot metadata, copy-on-write headroom and operator reserve")
	}
	return nil
}
