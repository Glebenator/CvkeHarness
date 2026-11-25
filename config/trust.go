package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

// Ancestor trust rule (plan 2.4, review finding C1).
//
// Whoever can write a directory can replace anything inside it, so a private
// 0700 directory is only private if every directory above it is too. Before
// the config directory, the secrets directory, a file:// secret or an
// exec:// helper is used, every directory from the filesystem root down to
// it must be owned by root or the current uid and must not be group- or
// other-writable. Shared sticky directories such as /tmp fail this rule on
// purpose: the sticky bit stops other users deleting entries, not creating
// look-alikes before you do. The home directory chain normally passes.
//
// The walk is descriptor-relative (internal/safefs with RefuseSymlinks):
// each component is examined through the already-verified parent, so once a
// directory has passed, nobody but root or the operator can change what its
// entries point to. Symlinks above the target are resolved first and the
// resulting real path is walked; the target directory itself, and the files
// opened in it, must not be symlinks.
//
// On Windows ownership and mode are not checked (there are no POSIX modes);
// safefs still refuses every reparse point on the path.

// trustedRoots is a test seam: directories at or above one of these paths
// are not ownership/mode checked (the shared system temp dir in tests).
// Production code leaves it nil, so the whole chain is checked.
var trustedRoots []string

// trustedDir is a verified, open directory.
type trustedDir struct {
	*safefs.Dir
	// path is the real path that was verified.
	path string
	// info describes the directory itself, read through its verified parent.
	info fs.FileInfo
	// chain holds the open ancestors (Windows pins them against renames).
	chain []*safefs.Dir
}

func (t *trustedDir) Close() error {
	if t == nil {
		return nil
	}
	var err error
	if t.Dir != nil {
		err = t.Dir.Close()
	}
	for i := len(t.chain) - 1; i >= 0; i-- {
		err = errors.Join(err, t.chain[i].Close())
	}
	return err
}

// coveredByTrustedRoot reports whether p is a trusted root or above one.
func coveredByTrustedRoot(p string) bool {
	for _, root := range trustedRoots {
		if p == root || strings.HasPrefix(root, strings.TrimSuffix(p, string(filepath.Separator))+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// openTrustedDir resolves dir's ancestors, verifies every directory above
// dir with checkAncestorDir, and opens dir itself without following a
// symlink. It does not judge dir's own owner or mode: callers apply the
// rule that fits (0700 for the config dir, the ancestor rule for a secret's
// directory). Errors keep fs.ErrNotExist and safefs.ErrSymlink in the chain.
func openTrustedDir(dir string) (*trustedDir, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%s must be an absolute path", dir)
	}
	dir = filepath.Clean(dir)
	parent, base := filepath.Dir(dir), filepath.Base(dir)
	if parent == dir {
		return nil, fmt.Errorf("%s is the filesystem root; use a dedicated directory", dir)
	}

	// Resolve symlinks strictly above dir. Whatever this finds is re-walked
	// below with symlinks refused, so a swap in between fails closed.
	resolver, err := safefs.New(safefs.Options{}).OpenDir(parent)
	if err != nil {
		return nil, err
	}
	realParent := resolver.RealPath()
	_ = resolver.Close()

	fsys := safefs.New(safefs.Options{RefuseSymlinks: true})
	root := filepath.VolumeName(realParent) + string(filepath.Separator)
	if ownershipChecks && !coveredByTrustedRoot(root) {
		fi, err := os.Lstat(root)
		if err != nil {
			return nil, err
		}
		if err := checkAncestorDir(root, fi); err != nil {
			return nil, err
		}
	}
	cur, err := fsys.OpenDir(root)
	if err != nil {
		return nil, err
	}
	td := &trustedDir{}
	fail := func(err error) (*trustedDir, error) {
		_ = cur.Close()
		_ = td.Close()
		return nil, err
	}

	var names []string
	for _, part := range strings.Split(strings.TrimPrefix(realParent, root), string(filepath.Separator)) {
		if part != "" {
			names = append(names, part)
		}
	}
	names = append(names, base)
	curPath := root
	for i, name := range names {
		next := filepath.Join(curPath, name)
		leaf := i == len(names)-1
		fi, err := cur.Lstat(name)
		if err != nil {
			return fail(err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			if leaf {
				return fail(fmt.Errorf("%s is a symlink: %w", next, safefs.ErrSymlink))
			}
			return fail(fmt.Errorf("%s changed while it was being verified: %w", next, safefs.ErrChanged))
		}
		if !fi.IsDir() {
			return fail(fmt.Errorf("%s is not a directory", next))
		}
		if !leaf && ownershipChecks && !coveredByTrustedRoot(next) {
			if err := checkAncestorDir(next, fi); err != nil {
				return fail(err)
			}
		}
		child, err := cur.OpenDir(name)
		if err != nil {
			return fail(err)
		}
		td.chain = append(td.chain, cur)
		cur, curPath = child, next
		if leaf {
			td.info = fi
		}
	}
	td.Dir, td.path = cur, curPath
	return td, nil
}

// untrustedAncestorHint is appended to every ancestor-rule failure.
const untrustedAncestorHint = "every directory above the CvkeHarness config, its secrets and exec:// helpers must be owned by you or root and not writable by group or others (shared or sticky directories such as /tmp are not allowed)"

// openTrustedFile opens path for reading after verifying its directory with
// openTrustedDir and the ancestor rule, refusing a symlink, a non-regular
// file and a file with more than one hard link. what names the file in
// errors ("secret file", "config file").
func openTrustedFile(path, what string) (*safefs.File, *trustedDir, error) {
	td, err := openTrustedDir(filepath.Dir(path))
	if err != nil {
		return nil, nil, describeOpenError(what, path, err)
	}
	if ownershipChecks {
		if err := checkAncestorDir(td.path, td.info); err != nil {
			_ = td.Close()
			return nil, nil, fmt.Errorf("%s %s: %w", what, path, err)
		}
	}
	f, err := td.OpenFile(filepath.Base(path))
	if err != nil {
		_ = td.Close()
		return nil, nil, describeOpenError(what, path, err)
	}
	return f, td, nil
}

// describeOpenError turns safefs and walk errors into operator guidance.
func describeOpenError(what, path string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s %s does not exist: %w", what, path, err)
	case errors.Is(err, safefs.ErrSymlink):
		return fmt.Errorf("%s %s is reached through a symlink (%v); point the reference at the real path, or replace the symlink with a real file or directory you own", what, path, err)
	case errors.Is(err, safefs.ErrHardLink):
		return fmt.Errorf("%s %s has more than one hard link, so another name could change it; replace it with a fresh copy (cp %s %s.new && mv %s.new %s)", what, path, path, path, path, path)
	case errors.Is(err, safefs.ErrNotRegular):
		return fmt.Errorf("%s %s is not a regular file", what, path)
	case errors.Is(err, safefs.ErrChanged):
		return fmt.Errorf("%s %s changed while it was being opened; retry, and check nobody else can write its directories", what, path)
	default:
		return fmt.Errorf("%s %s: %w", what, path, err)
	}
}
