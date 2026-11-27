// Plans filesystem grants while subtracting protected paths, home dotfiles, and bind aliases.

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

type access uint8

const (
	accRead access = 1 << iota
	accExec
	accWrite
	accDev
	accList
)

type grant struct {
	Path   string
	Access access
}

const maxGrants = 8192

var errTooManyGrants = errors.New("sandbox: too many grants (a read root split into more than 8192 entries)")

type planner struct {
	protected [][]string
	homes     [][]string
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

func (p *planner) addDevice(dev string, acc access) {
	fi, err := os.Lstat(dev)
	if err != nil || fi.Mode()&fs.ModeCharDevice == 0 {
		return
	}
	p.put(filepath.Clean(dev), acc)
}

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
		return false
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

func (p *planner) isProtected(parts []string) bool {
	for _, pat := range p.protected {
		if len(parts) >= len(pat) && matchComponents(pat, parts[:len(pat)]) {
			return true
		}
	}
	return false
}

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

func splitPath(p string) []string {
	p = strings.Trim(filepath.ToSlash(filepath.Clean(p)), "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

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
				continue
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

type mountEntry struct {
	Dev, Root, Point string
}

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

func mustBeGranted(grants []grant, path string, acc access) error {
	for _, g := range grants {
		if g.Path == path && g.Access&acc == acc {
			return nil
		}
	}
	return fmt.Errorf("sandbox: %s cannot be granted (protected or unresolvable)", path)
}
