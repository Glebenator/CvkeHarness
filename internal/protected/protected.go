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

// homeEntries are protected relative to the operator's home directory.
// Their components are always literal.
var homeEntries = []string{
	".cvkeharness", ".ssh", ".aws", ".codex", ".docker", ".gnupg",
	// Colima and OrbStack keep their Docker-compatible sockets and VM
	// credentials here on macOS (plan 2.2 socket denies).
	".colima", ".orbstack",
	// Lima and Podman machine VM sockets and SSH keys on macOS.
	".lima", ".local/share/containers/podman/machine",
	"Library/Keychains",
	// Directory-shaped credential stores secrets.IsCredentialTarget knows;
	// listed here too so allow-list sandboxes split around them.
	".kube", ".azure", ".config/gcloud",
}

// systemEntries are absolute Unix entries. A component containing a
// path.Match metacharacter is an intentional pattern (ssh_host_*, the uid
// under /run/user); every other component is literal. Aliases such as macOS
// /etc -> /private/etc and Linux /var/run -> /run are added by New after
// resolving symlinks.
var systemEntries = []string{
	"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d",
	"/etc/ssh/ssh_host_*", "/etc/letsencrypt", "/etc/wireguard",
	"/var/run/docker.sock", "/run/podman/podman.sock",
	"/run/user/*/docker.sock", "/run/user/*/podman/podman.sock",
}

// component is one path element. A literal name never goes through
// path.Match, so a home such as /srv/team[ops] needs no escaping anywhere.
type component struct {
	name    string
	pattern bool
}

type entry struct {
	path    string      // native spelling, as Entries reports it
	pattern bool        // some component is a pattern
	key     []component // comparison form: volume first, folded, aliases removed
}

// Set is an immutable protected path set for one operator. The zero value
// protects nothing beyond secrets.IsCredentialTarget in Denied.
type Set struct {
	entries []entry
	home    string
}

// Entry is one protected entry. Pattern reports whether some component of
// Path is a path.Match pattern (only the system globs such as
// /etc/ssh/ssh_host_*); every other component, including the whole home
// directory, is literal and must not be interpreted as a pattern.
type Entry struct {
	Path    string
	Pattern bool
}

// Host returns the set for the current user, using os.UserHomeDir. A missing
// home directory drops the home-relative entries; check Home before relying
// on the result.
func Host() Set {
	home, _ := osroot.Home()
	return New(home)
}

// New returns the set for an operator whose home directory is home (empty:
// no home-relative entries). It resolves the symlinked ancestors of every
// entry once, so both the lexical and the real spelling are protected (on
// macOS /etc/sudoers is really /private/etc/sudoers and a TMPDIR home under
// /var is really under /private/var).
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

// Home is the cleaned home directory the home-relative entries were built
// from, or "" when the set has none (New("") or a relative home). Callers
// that read on the model's behalf must refuse a set without a home: it
// silently lacks ~/.ssh, ~/.aws, ~/Library/Keychains and the harness state.
func (s Set) Home() string { return s.home }

// Entries returns the absolute entries, lexical and resolved spellings both,
// in a stable order. Only entries of New("") (the system entries) can
// contain pattern components, for example /etc/ssh/ssh_host_*; entries
// built from a home are literal paths even when the home contains *, ? or [.
// List reports which is which.
func (s Set) Entries() []string {
	out := make([]string, len(s.entries))
	for i, e := range s.entries {
		out[i] = e.path
	}
	return out
}

// List returns Entries with each entry's pattern flag.
func (s Set) List() []Entry {
	out := make([]Entry, len(s.entries))
	for i, e := range s.entries {
		out[i] = Entry{Path: e.path, Pattern: e.pattern}
	}
	return out
}

// Contains reports whether p (absolute) is a protected entry or lies beneath
// one, returning the matching entry. Relative paths never match; callers must
// make them absolute first.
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

// Overlaps reports whether a recursive walk of dir (absolute) could reach a
// protected entry: dir is an entry, lies beneath one, or is an ancestor of
// one. A listing tool rooted at such a directory can enumerate protected
// names even where it cannot open them.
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

// ChildNames returns, in FoldName form, the names of the protected entries
// that are direct children of dir (absolute): what a non-recursive listing
// of dir would show of the set. Pattern components are returned as
// patterns.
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

// Denied reports whether p must not be read or exposed: it is in the set or
// secrets.IsCredentialTarget recognizes it. The reason names the rule.
func (s Set) Denied(p string) (string, bool) {
	if entry, ok := s.Contains(p); ok {
		return "protected path " + entry, true
	}
	if secrets.IsCredentialTarget(p) {
		return "credential path", true
	}
	return "", false
}

// prefixMatch reports whether the components of prefix match the leading
// components of parts. A pattern component on either side matches the
// other side's name with path.Match (Overlaps compares a directory against
// entries that may hold patterns); two patterns compare literally.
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

// literal splits a cleaned absolute native path into literal components;
// a Windows volume name becomes the first component so C:\ and D:\ never
// compare equal ("" on Unix).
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

// comparisonKey folds every component and removes the macOS aliases from
// the literal prefix (the components before the first pattern).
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

// resolveAlias returns the real spelling of an entry when an ancestor is a
// symlink, or nil when it is unchanged or cannot be resolved. Only the
// longest existing literal prefix is resolved; pattern components and
// everything after them are kept as they are.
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
