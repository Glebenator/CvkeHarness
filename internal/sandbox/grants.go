package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// This file holds the OS-neutral half of an allow-list sandbox: turning
// "grant these roots" into concrete grants that never cover a protected
// path. Linux Landlock consumes it (sandbox_linux.go); it has no build tag so
// its tests also run on the macOS development host.

// access is an OS-neutral grant class. The Linux backend maps each class to
// Landlock rights masked by the running ABI (landlock_linux.go).
type access uint8

const (
	// accRead reads files and lists directories.
	accRead access = 1 << iota
	// accExec executes files.
	accExec
	// accWrite creates, writes, truncates, renames and removes beneath a
	// directory (the private TMPDIR only).
	accWrite
	// accDev writes, truncates and ioctls a device file (/dev/null, /dev/tty).
	accDev
)

// grant is one allow rule: Access applies to Path and, for a directory,
// everything beneath it. Path is always a real (symlink-free) path.
type grant struct {
	Path   string `json:"path"`
	Access access `json:"access"`
}

// maxGrants bounds a plan. A sibling walk over a huge directory would
// otherwise produce an unbounded rule set; refusing is fail-closed.
const maxGrants = 8192

var errTooManyGrants = errors.New("sandbox: too many grants (a read root split into more than 8192 entries)")

// planner computes "grant root minus protected set".
//
// Landlock is allow-list only and a directory rule covers its whole subtree,
// so a root that is an ancestor of a protected path is never granted itself.
// Instead the planner descends towards the protected path and grants only
// the non-protected siblings at each level (the realpath sibling walk):
//
//	grant /home/u  with protected /home/u/.ssh
//	  -> /home/u/notes.txt, /home/u/proj, ...   (never /home/u, never .ssh)
//
// Invariant (tested with randomized trees): no grant is, is beneath, or is
// an ancestor of a protected path. Consequences worth knowing:
//   - Every grant is a realpath and symlink entries are skipped, so a
//     symlinked root or entry cannot smuggle in its target; Landlock checks
//     the resolved file, so the target needs its own grant.
//   - A split directory is not itself readable as a directory (ls of $HOME
//     or /etc fails) because READ_DIR on it would cover the protected child.
//   - Entries created after the walk are simply not granted.
//   - Top-level $HOME dotfiles are never granted (.bashrc, .kube, .netrc...).
type planner struct {
	protected [][]string // component patterns (path.Match per component)
	home      string     // real $HOME, "" if none
	denied    func(string) bool
	grants    map[string]access
	err       error
}

func newPlanner(protectedPaths []string, home string, denied func(string) bool) *planner {
	p := &planner{home: home, denied: denied, grants: map[string]access{}}
	for _, e := range protectedPaths {
		if filepath.IsAbs(e) {
			p.protected = append(p.protected, splitPath(e))
		}
	}
	if p.denied == nil {
		p.denied = func(string) bool { return false }
	}
	return p
}

// add grants acc on root minus the protected set. A root that does not
// exist, cannot be resolved or cannot be listed grants nothing (less access,
// never more).
func (p *planner) add(root string, acc access) {
	if !filepath.IsAbs(root) {
		return
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return
	}
	p.walk(real, acc)
}

// addDevice grants acc on a character device given by its real path.
func (p *planner) addDevice(dev string, acc access) {
	fi, err := os.Lstat(dev)
	if err != nil || fi.Mode()&fs.ModeCharDevice == 0 || p.isProtected(splitPath(dev)) {
		return
	}
	p.put(filepath.Clean(dev), acc)
}

func (p *planner) walk(real string, acc access) {
	parts := splitPath(real)
	if p.isProtected(parts) || p.denied(real) {
		return
	}
	if !p.mustSplit(parts) {
		p.put(real, acc)
		return
	}
	entries, err := os.ReadDir(real)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if real == p.home && strings.HasPrefix(name, ".") {
			continue
		}
		if e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		p.walk(filepath.Join(real, name), acc)
	}
}

func (p *planner) put(real string, acc access) {
	if _, ok := p.grants[real]; !ok && len(p.grants) >= maxGrants {
		p.err = errTooManyGrants
		return
	}
	p.grants[real] |= acc
}

// result returns the grants sorted by path.
func (p *planner) result() ([]grant, error) {
	if p.err != nil {
		return nil, p.err
	}
	out := make([]grant, 0, len(p.grants))
	for path, acc := range p.grants {
		out = append(out, grant{Path: path, Access: acc})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// isProtected reports whether parts is a protected path or lies beneath one.
func (p *planner) isProtected(parts []string) bool {
	for _, pat := range p.protected {
		if len(parts) >= len(pat) && matchComponents(pat, parts[:len(pat)]) {
			return true
		}
	}
	return false
}

// mustSplit reports whether granting parts whole would cover a protected
// path (parts is a proper ancestor of one) or $HOME's dotfiles.
func (p *planner) mustSplit(parts []string) bool {
	for _, pat := range p.protected {
		if len(parts) < len(pat) && matchComponents(pat[:len(parts)], parts) {
			return true
		}
	}
	if p.home != "" {
		home := splitPath(p.home)
		return len(parts) <= len(home) && equalComponents(home[:len(parts)], parts)
	}
	return false
}

func matchComponents(pattern, names []string) bool {
	for i, pat := range pattern {
		if ok, err := path.Match(pat, names[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

func equalComponents(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// splitPath splits a cleaned absolute slash path into components; "/" is
// the empty slice.
func splitPath(p string) []string {
	p = strings.Trim(filepath.ToSlash(filepath.Clean(p)), "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// mountEntry is one line of /proc/self/mountinfo: the filesystem (Dev,
// major:minor), the directory of that filesystem shown (Root) and where it is
// shown (Point).
type mountEntry struct {
	Dev, Root, Point string
}

// parseMountinfo parses /proc/<pid>/mountinfo (proc(5)). Malformed lines are
// skipped.
func parseMountinfo(data string) []mountEntry {
	var out []mountEntry
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		out = append(out, mountEntry{Dev: f[2], Root: unescapeMount(f[3]), Point: unescapeMount(f[4])})
	}
	return out
}

// unescapeMount undoes the kernel's octal escaping of space, tab, newline
// and backslash in mountinfo paths.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal(s[i+1:i+4]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if s[i] < '0' || s[i] > '7' {
			return false
		}
	}
	return true
}

// bindAliases returns the other spellings under which mounts expose the
// protected entries. A bind mount is not a symlink, so realpath cannot see
// it: if /home/u is bind-mounted at /srv/u, granting /srv grants
// /srv/u/.ssh. Every mount whose point could contain an entry gives the
// entry's path inside that filesystem; every other mount of the same
// filesystem whose root is an ancestor of that path exposes the entry
// beneath its mount point, and one whose root lies inside the entry is
// protected as a whole. Mounts shadowed by later mounts only add harmless
// extra denies.
func bindAliases(protectedPaths []string, mounts []mountEntry) []string {
	var out []string
	seen := map[string]bool{}
	for _, entry := range protectedPaths {
		pat := splitPath(entry)
		seen[joinParts(pat)] = true
		for _, h := range mounts {
			hp := splitPath(h.Point)
			if len(hp) > len(pat) || !matchComponents(pat[:len(hp)], hp) {
				continue
			}
			fsPat := append(splitPath(h.Root), pat[len(hp):]...)
			for _, m := range mounts {
				if m.Dev != h.Dev || m == h {
					continue
				}
				root := splitPath(m.Root)
				var alias string
				switch {
				case len(root) <= len(fsPat) && matchComponents(fsPat[:len(root)], root):
					alias = joinParts(append(splitPath(m.Point), fsPat[len(root):]...))
				case len(root) > len(fsPat) && matchComponents(fsPat, root[:len(fsPat)]):
					alias = joinParts(splitPath(m.Point))
				default:
					continue
				}
				if !seen[alias] {
					seen[alias] = true
					out = append(out, alias)
				}
			}
		}
	}
	return out
}

func joinParts(parts []string) string { return "/" + strings.Join(parts, "/") }

// mustBeGranted checks that the plan grants exactly path (used for the
// private TMPDIR, which must never be split or dropped).
func mustBeGranted(grants []grant, path string, acc access) error {
	for _, g := range grants {
		if g.Path == path && g.Access&acc == acc {
			return nil
		}
	}
	return fmt.Errorf("sandbox: %s cannot be granted (protected or unresolvable)", path)
}
