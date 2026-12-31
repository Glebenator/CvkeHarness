// Resolves and verifies NGINX certificate, content, log, and socket references under trusted trees.

package recovery

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	refCertificate = "certificate"
	refContent     = "content"
	refLog         = "log"
	refSocket      = "socket"
)

type nginxRef struct {
	Kind, Path string
}

type ServiceReference struct {
	Kind     string `json:"kind"`
	Path     string `json:"path"`
	Resolved string `json:"resolved"`
	Device   uint64 `json:"device"`
	Inode    uint64 `json:"inode"`
}

var referenceOwnerOK = func(uid uint32) bool { return uid == 0 || int64(uid) == int64(os.Geteuid()) }

func trustedOwnerUIDs(owners []string) (map[uint32]bool, error) {
	uids := map[uint32]bool{}
	for _, o := range owners {
		id := o
		if _, err := strconv.ParseUint(o, 10, 32); err != nil {
			u, err := user.Lookup(o)
			if err != nil {
				return nil, fmt.Errorf("trusted owner %s cannot be resolved on this host: %w", o, err)
			}
			id = u.Uid
		}
		n, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("trusted owner %s has no numeric uid", o)
		}
		uids[uint32(n)] = true
	}
	return uids, nil
}

func resolveReferences(s NGINXService, refs []nginxRef) ([]ServiceReference, error) {
	seen := map[nginxRef]bool{}
	var unique []nginxRef
	for _, r := range refs {
		if !seen[r] {
			seen[r] = true
			unique = append(unique, r)
		}
	}
	sort.Slice(unique, func(i, j int) bool {
		if unique[i].Kind != unique[j].Kind {
			return unique[i].Kind < unique[j].Kind
		}
		return unique[i].Path < unique[j].Path
	})
	out := make([]ServiceReference, 0, len(unique))
	for _, r := range unique {
		got, err := resolveReference(s, r)
		if err != nil {
			return nil, err
		}
		out = append(out, got)
	}
	return out, nil
}

func verifyReferences(s NGINXService, refs []ServiceReference) error {
	for _, want := range refs {
		got, err := resolveReference(s, nginxRef{want.Kind, want.Path})
		if err != nil {
			return fmt.Errorf("NGINX %s reference %s changed since review; prepare again: %w", want.Kind, want.Path, err)
		}
		if got != want {
			return fmt.Errorf("NGINX %s reference %s changed since review (now %s); prepare again", want.Kind, want.Path, got.Resolved)
		}
	}
	return nil
}

func resolveReference(s NGINXService, r nginxRef) (ServiceReference, error) {
	var allowed []string
	switch r.Kind {
	case refCertificate:
		allowed = append([]string{s.Prefix}, s.CertificateDirectories...)
	case refContent:
		allowed = s.ContentDirectories
	case refLog:
		allowed = s.LogDirectories
	case refSocket:
		if !slices.Contains(s.UpstreamSockets, r.Path) {
			return ServiceReference{}, fmt.Errorf("socket %s is not a configured upstream socket", r.Path)
		}
		allowed = []string{filepath.Dir(r.Path)}
	default:
		return ServiceReference{}, fmt.Errorf("unknown NGINX reference kind %q", r.Kind)
	}
	resolved, fi, err := resolveLeaf(r.Path)
	if err != nil {
		return ServiceReference{}, fmt.Errorf("NGINX %s %s: %w", r.Kind, r.Path, err)
	}
	root := ""
	for _, a := range allowed {
		ra, err := filepath.EvalSymlinks(a)
		if err != nil {
			continue
		}
		if within(resolved, ra) && (resolved != ra || r.Kind == refContent) {
			root = ra
			break
		}
	}
	if root == "" {
		return ServiceReference{}, fmt.Errorf("NGINX %s %s resolves to %s, outside the configured %s directories", r.Kind, r.Path, resolved, r.Kind)
	}
	if r.Kind == refSocket {
		if want, err := filepath.EvalSymlinks(filepath.Dir(r.Path)); err != nil || resolved != filepath.Join(want, filepath.Base(r.Path)) {
			return ServiceReference{}, fmt.Errorf("NGINX socket %s resolves to %s, not the configured socket", r.Path, resolved)
		}
		if engineSocket(resolved) {
			return ServiceReference{}, fmt.Errorf("NGINX socket %s resolves to a container engine socket", r.Path)
		}
	}
	if _, denied := recoveryProtected.Contains(resolved); denied && !(r.Kind == refCertificate && insideAny(resolved, s.CertificateDirectories)) {
		return ServiceReference{}, fmt.Errorf("NGINX %s %s resolves to protected %s", r.Kind, r.Path, resolved)
	}
	anchor := filepath.Dir(resolved)
	switch r.Kind {
	case refCertificate:
		if fi == nil {
			return ServiceReference{}, fmt.Errorf("NGINX certificate %s does not exist", r.Path)
		}
		if !fi.Mode().IsRegular() {
			return ServiceReference{}, fmt.Errorf("NGINX certificate %s is not a regular file", r.Path)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return ServiceReference{}, fmt.Errorf("NGINX certificate %s is group- or world-writable", r.Path)
		}
		anchor = resolved
	case refContent:
		if fi == nil || !fi.IsDir() {
			return ServiceReference{}, fmt.Errorf("NGINX content directory %s does not exist or is not a directory", r.Path)
		}
		anchor = resolved
	case refLog:
		if fi != nil && !fi.Mode().IsRegular() {
			return ServiceReference{}, fmt.Errorf("NGINX log %s is not a regular file", r.Path)
		}
	case refSocket:
		if fi != nil && fi.Mode()&fs.ModeSocket == 0 {
			return ServiceReference{}, fmt.Errorf("NGINX upstream %s is not a socket", r.Path)
		}
	}
	last := anchor
	if r.Kind == refCertificate {
		last = filepath.Dir(anchor)
	}
	var extra map[uint32]bool
	if r.Kind == refSocket || r.Kind == refContent {
		if extra, err = trustedOwnerUIDs(s.TrustedOwners); err != nil {
			return ServiceReference{}, fmt.Errorf("NGINX %s %s: %w", r.Kind, r.Path, err)
		}
	}
	if err := trustedTree(root, last, extra); err != nil {
		return ServiceReference{}, fmt.Errorf("NGINX %s %s: %w", r.Kind, r.Path, err)
	}
	ai, err := os.Lstat(anchor)
	if err != nil {
		return ServiceReference{}, fmt.Errorf("NGINX %s %s: %w", r.Kind, r.Path, err)
	}
	key := keyOfInfo(ai)
	return ServiceReference{Kind: r.Kind, Path: r.Path, Resolved: resolved, Device: key.dev, Inode: key.ino}, nil
}

func resolveLeaf(p string) (string, os.FileInfo, error) {
	resolved, err := filepath.EvalSymlinks(p)
	if err == nil {
		fi, err := os.Lstat(resolved)
		return resolved, fi, err
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", nil, err
	}
	if _, lerr := os.Lstat(p); lerr == nil {
		return "", nil, fmt.Errorf("is a dangling symlink")
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil {
		return "", nil, fmt.Errorf("its directory does not exist")
	}
	return filepath.Join(dir, filepath.Base(p)), nil, nil
}

func trustedTree(root, last string, extra map[uint32]bool) error {
	if !within(last, root) {
		return fmt.Errorf("%s is outside %s", last, root)
	}
	dirs := []string{root}
	if rest := strings.TrimPrefix(last, root); rest != "" {
		cur := root
		for _, part := range strings.Split(strings.Trim(rest, string(filepath.Separator)), string(filepath.Separator)) {
			cur = filepath.Join(cur, part)
			dirs = append(dirs, cur)
		}
	}
	for _, d := range dirs {
		fi, err := os.Lstat(d)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", d)
		}
		if uid, ok := ownerOf(fi); !ok || !(referenceOwnerOK(uid) || extra[uid]) {
			return fmt.Errorf("directory %s is owned by uid %d, neither root, the executor nor a trusted owner of the service", d, uid)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("directory %s is group- or world-writable", d)
		}
	}
	return nil
}
