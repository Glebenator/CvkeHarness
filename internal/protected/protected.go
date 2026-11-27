// Package protected defines the protected path set of plan section 2.2: the
// harness's own state, the operator's credential stores, host secrets and
// container-engine sockets. It is the single definition shared by the typed
// read tools (internal/safefs), the shell classifier (S1-09) and the Tier A
// sandboxes (S1-11, S1-12), and it depends only on internal/secrets so every
// one of them can import it without cycles.
//
// A Set matches paths by whole components, never by substring. Matching is
// purely lexical; callers that touch the filesystem must match the real
// (symlink-resolved) path of what they actually open, as safefs does.
//
// Components compare in their secrets.FoldName form on every OS, and
// absolute paths with the macOS /System/Volumes/Data and /private aliases
// removed (secrets.PathKey), so no spelling that a case-insensitive volume
// or a firmlink opens as a protected file escapes the set.
package protected

import (
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

var homeEntries = []string{
	".cvkeharness", ".ssh", ".aws", ".codex", ".docker", ".gnupg",
	".colima", ".orbstack",
	".lima", ".local/share/containers/podman/machine",
	"Library/Keychains",
	".kube", ".azure", ".config/gcloud",
}

var systemEntries = []string{
	"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d",
	"/etc/ssh/ssh_host_*", "/etc/letsencrypt", "/etc/wireguard",
	"/var/run/docker.sock", "/run/podman/podman.sock",
	"/run/user/*/docker.sock", "/run/user/*/podman/podman.sock",
}

type component struct {
	name    string
	pattern bool
}

type entry struct {
	path    string
	pattern bool
	key     []component
}

type Set struct {
	entries []entry
	home    string
}

type Entry struct {
	Path    string
	Pattern bool
}

func Host() Set {
	home, _ := osroot.Home()
	return New(home)
}

func New(home string) Set {
	var set Set
	var raw [][]component
	if home != "" && filepath.IsAbs(home) {
		set.home = filepath.Clean(home)
		base := literal(set.home)
		for _, e := range homeEntries {
			comps := append([]component(nil), base...)
			for _, name := range strings.Split(e, "/") {
				comps = append(comps, component{name: name})
			}
			raw = append(raw, comps)
		}
	}
	if runtime.GOOS != "windows" {
		for _, e := range systemEntries {
			comps := []component{{}}
			for _, name := range strings.Split(strings.TrimPrefix(e, "/"), "/") {
				comps = append(comps, component{name: name, pattern: strings.ContainsAny(name, "*?[")})
			}
			raw = append(raw, comps)
		}
	}
	seen := map[string]bool{}
	for _, comps := range raw {
		for _, c := range [][]component{comps, resolveAlias(comps)} {
			if c == nil {
				continue
			}
			e := newEntry(c)
			if !seen[e.path] {
				seen[e.path] = true
				set.entries = append(set.entries, e)
			}
		}
	}
	return set
}

func (s Set) Home() string { return s.home }

func (s Set) Entries() []string {
	out := make([]string, len(s.entries))
	for i, e := range s.entries {
		out[i] = e.path
	}
	return out
}

func (s Set) List() []Entry {
	out := make([]Entry, len(s.entries))
	for i, e := range s.entries {
		out[i] = Entry{Path: e.path, Pattern: e.pattern}
	}
	return out
}

func (s Set) Contains(p string) (string, bool) {
	parts, ok := keyOf(p)
	if !ok {
		return "", false
	}
	for _, e := range s.entries {
		if prefixMatch(e.key, parts) {
			return e.path, true
		}
	}
	return "", false
}

func (s Set) Overlaps(dir string) bool {
	parts, ok := keyOf(dir)
	if !ok {
		return false
	}
	for _, e := range s.entries {
		if prefixMatch(e.key, parts) || prefixMatch(parts, e.key) {
			return true
		}
	}
	return false
}

func (s Set) ChildNames(dir string) []string {
	parts, ok := keyOf(dir)
	if !ok {
		return nil
	}
	var out []string
	for _, e := range s.entries {
		if len(e.key) == len(parts)+1 && prefixMatch(parts, e.key) && !slices.Contains(out, e.key[len(parts)].name) {
			out = append(out, e.key[len(parts)].name)
		}
	}
	return out
}

func (s Set) Denied(p string) (string, bool) {
	if entry, ok := s.Contains(p); ok {
		return "protected path " + entry, true
	}
	if secrets.IsCredentialTarget(p) {
		return "credential path", true
	}
	return "", false
}

func prefixMatch(prefix, parts []component) bool {
	if len(parts) < len(prefix) {
		return false
	}
	for i, p := range prefix {
		q := parts[i]
		var ok bool
		switch {
		case p.pattern && !q.pattern:
			ok, _ = path.Match(p.name, q.name)
		case q.pattern && !p.pattern:
			ok, _ = path.Match(q.name, p.name)
		default:
			ok = p.name == q.name
		}
		if !ok {
			return false
		}
	}
	return true
}

func literal(p string) []component {
	vol := filepath.VolumeName(p)
	comps := []component{{name: vol}}
	for _, c := range strings.Split(filepath.ToSlash(p[len(vol):]), "/") {
		if c != "" {
			comps = append(comps, component{name: c})
		}
	}
	return comps
}

func keyOf(p string) ([]component, bool) {
	if !filepath.IsAbs(p) {
		return nil, false
	}
	return comparisonKey(literal(filepath.Clean(p))), true
}

func newEntry(comps []component) entry {
	e := entry{path: nativePath(comps), key: comparisonKey(comps)}
	for _, c := range comps {
		e.pattern = e.pattern || c.pattern
	}
	return e
}

func comparisonKey(comps []component) []component {
	n := len(comps)
	for i, c := range comps {
		if c.pattern {
			n = i
			break
		}
	}
	names := make([]string, 0, n)
	for _, c := range comps[1:n] {
		names = append(names, c.name)
	}
	key := []component{{name: strings.ToLower(comps[0].name)}}
	for _, name := range strings.Split(secrets.PathKey("/"+strings.Join(names, "/")), "/")[1:] {
		if name != "" {
			key = append(key, component{name: name})
		}
	}
	for _, c := range comps[n:] {
		key = append(key, component{name: secrets.FoldName(c.name), pattern: c.pattern})
	}
	return key
}

func nativePath(comps []component) string {
	names := make([]string, 0, len(comps)-1)
	for _, c := range comps[1:] {
		names = append(names, c.name)
	}
	return comps[0].name + string(filepath.Separator) + strings.Join(names, string(filepath.Separator))
}

func resolveAlias(comps []component) []component {
	n := len(comps)
	for i, c := range comps {
		if c.pattern {
			n = i
			break
		}
	}
	for k := n; k > 1; k-- {
		real, err := filepath.EvalSymlinks(nativePath(comps[:k]))
		if err != nil {
			continue
		}
		out := append(literal(real), comps[k:]...)
		if nativePath(out) == nativePath(comps) {
			return nil
		}
		return out
	}
	return nil
}
