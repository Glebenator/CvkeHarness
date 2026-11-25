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
package protected

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

// homeEntries are protected relative to the operator's home directory.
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

// systemEntries are absolute Unix entries; patterns use path.Match syntax per
// component. Aliases such as macOS /etc -> /private/etc and Linux
// /var/run -> /run are added by New after resolving symlinks.
var systemEntries = []string{
	"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d",
	"/etc/ssh/ssh_host_*", "/etc/letsencrypt", "/etc/wireguard",
	"/var/run/docker.sock", "/run/podman/podman.sock",
	"/run/user/*/docker.sock", "/run/user/*/podman/podman.sock",
}

// Set is an immutable protected path set for one operator. The zero value
// protects nothing beyond secrets.IsCredentialTarget in Denied.
type Set struct {
	entries []string
	fold    bool
	home    string
}

// Host returns the set for the current user, using os.UserHomeDir. A missing
// home directory drops the home-relative entries; check Home before relying
// on the result.
func Host() Set {
	home, _ := os.UserHomeDir()
	return New(home)
}

// New returns the set for an operator whose home directory is home (empty:
// no home-relative entries). It resolves the symlinked ancestors of every
// entry once, so both the lexical and the real spelling are protected (on
// macOS /etc/sudoers is really /private/etc/sudoers and a TMPDIR home under
// /var is really under /private/var).
func New(home string) Set {
	set := Set{fold: runtime.GOOS == "darwin" || runtime.GOOS == "windows"}
	var raw []string
	if home != "" && filepath.IsAbs(home) {
		set.home = filepath.Clean(home)
		for _, e := range homeEntries {
			raw = append(raw, filepath.Join(home, filepath.FromSlash(e)))
		}
	}
	if runtime.GOOS != "windows" {
		raw = append(raw, systemEntries...)
	}
	seen := map[string]bool{}
	for _, e := range raw {
		for _, v := range []string{filepath.Clean(e), resolveAlias(e)} {
			if v != "" && !seen[v] {
				seen[v] = true
				set.entries = append(set.entries, v)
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
// in a stable order. An entry may contain path.Match metacharacters in a
// component (for example /etc/ssh/ssh_host_*); the sandbox sibling walk uses
// these to subtract protected children from granted read roots.
func (s Set) Entries() []string { return append([]string(nil), s.entries...) }

// Contains reports whether p (absolute) is a protected entry or lies beneath
// one, returning the matching entry. Relative paths never match; callers must
// make them absolute first.
func (s Set) Contains(p string) (string, bool) {
	if !filepath.IsAbs(p) {
		return "", false
	}
	parts := components(filepath.Clean(p))
	for _, entry := range s.entries {
		if s.prefixMatch(components(entry), parts) {
			return entry, true
		}
	}
	return "", false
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

func (s Set) prefixMatch(pattern, parts []string) bool {
	if len(parts) < len(pattern) {
		return false
	}
	for i, pat := range pattern {
		name := parts[i]
		if s.fold {
			pat, name = strings.ToLower(pat), strings.ToLower(name)
		}
		if ok, err := path.Match(pat, name); err != nil || !ok {
			return false
		}
	}
	return true
}

// components splits a cleaned absolute path; a Windows volume name becomes
// the first component so C:\ and D:\ never compare equal.
func components(p string) []string {
	vol := filepath.VolumeName(p)
	rest := filepath.ToSlash(p[len(vol):])
	parts := []string{strings.ToLower(vol)}
	for _, c := range strings.Split(rest, "/") {
		if c != "" {
			parts = append(parts, c)
		}
	}
	return parts
}

// resolveAlias returns the real spelling of entry when an ancestor is a
// symlink, or "" when it is unchanged or cannot be resolved. Glob components
// stay literal; only the longest existing literal ancestor is resolved.
func resolveAlias(entry string) string {
	entry = filepath.Clean(entry)
	dir, rest := entry, ""
	for {
		if !strings.ContainsAny(dir, "*?[") {
			if real, err := filepath.EvalSymlinks(dir); err == nil {
				out := filepath.Join(real, rest)
				if out == entry {
					return ""
				}
				return out
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		rest = filepath.Join(filepath.Base(dir), rest)
		dir = parent
	}
}
