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

// Kinds of NGINX references outside the config's includes.
const (
	refCertificate = "certificate" // certificates, keys, password and htpasswd files
	refContent     = "content"     // root/alias directories
	refLog         = "log"         // access/error log files
	refSocket      = "socket"      // upstream unix sockets
)

// nginxRef is one reference the grammar admitted lexically.
type nginxRef struct {
	Kind, Path string
}

// ServiceReference binds a file, directory or socket a reviewed config
// points NGINX at (other than its includes) to what it resolved to when the
// plan was prepared. The grammar's checks are lexical; NGINX opens these by
// pathname, so verifyServiceIdentity resolves each one again before NGINX
// validates or reloads the configuration and refuses any change.
type ServiceReference struct {
	Kind     string `json:"kind"`
	Path     string `json:"path"`
	Resolved string `json:"resolved"`
	// Device and Inode identify the anchor: the certificate file or content
	// directory itself, or the directory holding a log file or socket (logs
	// rotate and sockets are re-created).
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// referenceOwnerOK reports a directory owner the executor trusts: root or
// the executor's own account. Anyone else could rename entries inside.
var referenceOwnerOK = func(uid uint32) bool { return uid == 0 || int64(uid) == int64(os.Geteuid()) }

// trustedOwnerUIDs resolves a service's trusted_owners (see NGINXService)
// to uids. A name the host cannot resolve is an error: the reference it
// would admit is refused rather than silently judged without it.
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

// resolveReferences resolves refs (deduplicated, in a stable order) and
// verifies each one; see resolveReference.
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

// verifyReferences resolves every reviewed reference again and refuses a
// different resolution, anchor identity or trust.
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

// resolveReference resolves r through every symlink and requires:
//   - the resolved location to lie inside one of the operator's resolved
//     directories for its kind (a certificate may also be in the service
//     prefix; a socket must be exactly a configured socket), so a symlink
//     such as Let's Encrypt's live/ -> archive/ is followed but may not
//     leave the allowed directories;
//   - every directory from that allowed directory down to the reference to
//     be owned by root or the executor (or, for sockets and content, an
//     account in the service's trusted_owners) and not group- or
//     world-writable;
//   - certificates to be existing regular files that are not group- or
//     world-writable, content to be an existing directory, a log to be a
//     regular file or not exist yet, a socket to be a socket or not exist
//     yet (its directory must exist).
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
	// The trusted tree: the allowed directory down to the anchor's
	// directory (the anchor itself when it is a directory).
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

// resolveLeaf resolves p through every symlink. A missing final component
// resolves through its directory, which must exist; a dangling symlink is
// refused. fi describes the resolved file, nil when it does not exist.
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

// trustedTree requires every directory from root down to last (both
// resolved, last inside or equal to root) to be a real directory owned by
// root, the executor or an extra trusted uid, and not group- or
// world-writable.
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
