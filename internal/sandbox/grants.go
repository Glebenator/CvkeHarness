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

	"github.com/glebenator/cvkeharness/internal/protected"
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
	// accList lists a directory (and, as Landlock rules cover a subtree,
	// every directory beneath it) without reading any file. It is given to
	// a directory split only to withhold credential-named files.
	accList
)

// grant is one allow rule: Access applies to Path and, for a directory,
// everything beneath it. Path is always a real (symlink-free) path; it may
// hold any bytes, including invalid UTF-8.
type grant struct {
	Path   string
	Access access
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
//   - Top-level dotfiles of every home are never granted (.bashrc, .kube,
//     .netrc...).
//
// Credential-named entries (the canonical secrets.IsCredentialTarget
// matcher, passed as denied: .env, *.pem, *.key, id_rsa, .netrc,
// .git-credentials, .kube, ...) are handled per directory: a directory is
// granted whole only if none of its direct children is a credential target
// when the plan is made. Otherwise it is split like a protected ancestor,
// the matching children are withheld, and the directory itself gets accList
// (names listable, ls and git keep working) unless something withheld
// beneath it is a directory, whose listing accList would expose. Landlock
// cannot express name patterns, so what stays readable is: credential-named
// files created after planning, and credential-named entries nested deeper
// than a direct child of a directory that was granted whole (proj/.env is
// withheld; proj/sub/.env is not unless proj/sub itself had to be split).
//
// Protected entries are path.Match patterns per component; literal paths
// (homes, mount points) must be passed through escapeGlob first.
type planner struct {
	protected [][]string // component patterns (path.Match per component)
	homes     [][]string // real home directories, literal components
	denied    func(string) bool
	grants    map[string]access
	err       error
}

func newPlanner(protectedPatterns, homes []string, denied func(string) bool) *planner {
	p := &planner{denied: denied, grants: map[string]access{}}
	for _, e := range protectedPatterns {
		if filepath.IsAbs(e) {
			p.protected = append(p.protected, splitPath(e))
		}
	}
	for _, h := range homes {
		if filepath.IsAbs(h) {
			p.homes = append(p.homes, splitPath(h))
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

// addDevice grants acc on a character device given by its real path. The
// baseline device table is fixed and never consults the protected set: /dev
// is protected as a whole (raw disks), and the devices are what makes
// "> /dev/null" and git work.
func (p *planner) addDevice(dev string, acc access) {
	fi, err := os.Lstat(dev)
	if err != nil || fi.Mode()&fs.ModeCharDevice == 0 {
		return
	}
	p.put(filepath.Clean(dev), acc)
}

// walk grants acc on real (a symlink-free path) minus what must be withheld
// and reports whether a directory was withheld at or beneath real.
func (p *planner) walk(real string, acc access) (withheldDir bool) {
	parts := splitPath(real)
	fi, err := os.Lstat(real)
	if err != nil || fi.Mode()&fs.ModeSymlink != 0 {
		return false
	}
	if p.isProtected(parts) || p.denied(real) {
		return fi.IsDir()
	}
	if !fi.IsDir() {
		p.put(real, acc)
		return false
	}
	entries, err := os.ReadDir(real)
	if err != nil {
		return false // unlistable: cannot check what it holds, grant nothing
	}
	split := p.mustSplit(parts)
	if !split {
		for _, e := range entries {
			if p.denied(filepath.Join(real, e.Name())) {
				split = true
				break
			}
		}
		if !split {
			p.put(real, acc)
			return false
		}
	}
	home := p.isHome(parts)
	for _, e := range entries {
		name := e.Name()
		if home && strings.HasPrefix(name, ".") {
			withheldDir = withheldDir || e.IsDir()
			continue
		}
		if e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		if p.walk(filepath.Join(real, name), acc) {
			withheldDir = true
		}
	}
	if !p.mustSplit(parts) && !withheldDir {
		p.put(real, accList)
	}
	return withheldDir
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
// path (parts is a proper ancestor of one) or a home's dotfiles.
func (p *planner) mustSplit(parts []string) bool {
	for _, pat := range p.protected {
		if len(parts) < len(pat) && matchComponents(pat[:len(parts)], parts) {
			return true
		}
	}
	for _, home := range p.homes {
		if len(parts) <= len(home) && equalComponents(home[:len(parts)], parts) {
			return true
		}
	}
	return false
}

func (p *planner) isHome(parts []string) bool {
	for _, home := range p.homes {
		if len(parts) == len(home) && equalComponents(home, parts) {
			return true
		}
	}
	return false
}

// escapeGlob quotes the path.Match metacharacters of a literal path so it
// can sit in the protected pattern list: a home or mount point named
// "backup[2026]" must match itself, not the class [2026].
func escapeGlob(s string) string {
	if !strings.ContainsAny(s, `*?[\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '*', '?', '[', '\\':
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func escapeParts(parts []string) []string {
	out := make([]string, len(parts))
	for i, c := range parts {
		out[i] = escapeGlob(c)
	}
	return out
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

// protectedPatterns returns the protected set for homes as planner
// patterns: the system entries as they are (intentional globs such as
// /etc/ssh/ssh_host_*) plus every home-relative entry under the lexical and
// the real spelling of each home and of the entry itself, escaped, since a
// home path is literal ("/srv/backup[2026]/u").
func protectedPatterns(homes []string) []string {
	sys := protected.New("").Entries()
	out := append([]string(nil), sys...)
	seen, isSys := map[string]bool{}, map[string]bool{}
	for _, e := range sys {
		seen[e], isSys[e] = true, true
	}
	add := func(literal string) {
		if pat := escapeGlob(filepath.Clean(literal)); !seen[pat] {
			seen[pat] = true
			out = append(out, pat)
		}
	}
	for _, h := range homes {
		h = filepath.Clean(h)
		spellings := []string{h}
		if real, err := filepath.EvalSymlinks(h); err == nil && real != h {
			spellings = append(spellings, real)
		}
		for _, e := range protected.New(h).Entries() {
			if isSys[e] {
				continue
			}
			add(e)
			rel, err := filepath.Rel(h, e)
			if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
				continue // a resolved alias outside the home
			}
			for _, sp := range spellings {
				lex := filepath.Join(sp, rel)
				add(lex)
				if real, err := filepath.EvalSymlinks(lex); err == nil {
					add(real)
				}
			}
		}
	}
	return out
}

// realHomes returns each home's real spelling (or the cleaned lexical one
// when it cannot be resolved), for the planner's dotfile split.
func realHomes(homes []string) []string {
	var out []string
	for _, h := range homes {
		h = filepath.Clean(h)
		out = append(out, h)
		if real, err := filepath.EvalSymlinks(h); err == nil && real != h {
			out = append(out, real)
		}
	}
	return out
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
// protected entries (patterns in, patterns out; mountinfo paths are
// literal and escaped). A bind mount is not a symlink, so realpath cannot see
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
			fsPat := append(escapeParts(splitPath(h.Root)), pat[len(hp):]...)
			for _, m := range mounts {
				if m.Dev != h.Dev || m == h {
					continue
				}
				root := splitPath(m.Root)
				var alias string
				switch {
				case len(root) <= len(fsPat) && matchComponents(fsPat[:len(root)], root):
					alias = joinParts(append(escapeParts(splitPath(m.Point)), fsPat[len(root):]...))
				case len(root) > len(fsPat) && matchComponents(fsPat, root[:len(fsPat)]):
					alias = joinParts(escapeParts(splitPath(m.Point)))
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
