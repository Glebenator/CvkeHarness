package secrets

import (
	"path"
	"regexp"
	"runtime"
	"strings"
)

const redacted = "REDACTED"

// Provider prefixes and minimum payload lengths carry more evidence than
// a generic field name, bare URL userinfo, or an opaque header value.
const providerLiteral = `((?:AKIA|ASIA)[A-Z0-9]{16}\b|(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox(?:[aboprs]|e(?:\.xox[aboprs])?)-[A-Za-z0-9-]{12,}|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}|AIza[A-Za-z0-9_-]{35,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|sk-(?:or-v1-)?[A-Za-z0-9_-]{20,}|tvly-[A-Za-z0-9_-]{16,})`

var (
	providerToken        = regexp.MustCompile(`\b` + providerLiteral)
	encodedBoundaryToken = regexp.MustCompile(`(?:\b|\\[nrt]|%[0-9A-Fa-f]{2})` + providerLiteral)
	uriCredentials       = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://([^:/@?#\s"'<>]*:[^/?#\s"'<>]*)@`)
	authHeader           = regexp.MustCompile(`(?i)\bauthorization[ \t]*[:=][ \t]*(?:basic|bearer|token)[ \t]+([a-z0-9._~+/=-]+)`)
	cookieHeader         = regexp.MustCompile(`(?i)\bset-cookie[ \t]*:[ \t]*([^\r\n]+)`)
)

// Mask redacts recognized secrets in one complete text record. Use it at
// the UI rendering boundary, after terminal sanitization, so secrets split
// by terminal escape sequences can be recognized once those are removed.
func Mask(s string) string {
	snapshot := literals.Load()
	if looksLikeJSON(s) {
		if snapshot.contains(s) {
			return `"` + redacted + `"`
		}
		return maskJSON(s, snapshot)
	}
	return maskText(s, snapshot)
}

// PolicyTrigger reports whether s contains a high-confidence literal secret
// that must escalate policy (data.credential_access). Generic assignments,
// URL userinfo and opaque authorization headers are only masked.
func PolicyTrigger(s string) bool {
	if strings.Contains(s, "-----BEGIN ") {
		var confident bool
		walkPrivateKeys(s, func(_, _ int, key bool) bool {
			confident = key
			return !confident
		})
		if confident {
			return true
		}
	}
	for _, match := range tokenPattern(s).FindAllStringSubmatchIndex(s, -1) {
		token := s[match[2]:match[3]]
		if (strings.HasPrefix(token, "AKIA") || strings.HasPrefix(token, "ASIA")) && strings.HasSuffix(token, "EXAMPLE") {
			continue
		}
		return true
	}
	return false
}

func maskText(s string, snapshot *literalSet) string {
	if snapshot != nil {
		s = snapshot.replacer.Replace(s)
	}
	if strings.Contains(s, "-----BEGIN ") {
		var out replacements
		walkPrivateKeys(s, func(start, end int, _ bool) bool {
			out.add(s, start, end, redacted)
			return true
		})
		s = out.finish(s)
	}
	if strings.Contains(s, "://") {
		s = redactCapture(s, uriCredentials)
	}
	if strings.IndexAny(s, ":=") >= 0 {
		s = redactCapture(s, cookieHeader)
		s = redactCapture(s, authHeader)
		s = maskAssignments(s)
	}
	return redactCapture(s, tokenPattern(s))
}

func tokenPattern(s string) *regexp.Regexp {
	if strings.ContainsAny(s, `\%`) {
		return encodedBoundaryToken
	}
	return providerToken
}

func redactCapture(s string, pattern *regexp.Regexp) string {
	var out replacements
	for _, match := range pattern.FindAllStringSubmatchIndex(s, -1) {
		out.add(s, match[2], match[3], redacted)
	}
	return out.finish(s)
}

// IsCredentialTarget reports whether a path names a credential store. It
// accepts local or remote path syntax and does no filesystem IO. Names are
// compared in their FoldName form and absolute paths with PathKey's macOS
// aliases removed, so a spelling a case-insensitive volume opens as the same
// file matches too. Callers should also check the symlink-resolved path when
// available.
func IsCredentialTarget(target string) bool {
	normalized := FoldName(strings.ReplaceAll(target, `\`, "/"))
	drive := len(normalized) >= 2 && normalized[0] >= 'a' && normalized[0] <= 'z' && normalized[1] == ':'
	if drive {
		normalized = normalized[2:]
	} else if prefix, _, _ := strings.Cut(normalized, "/"); prefix != "" {
		hostEnd := strings.IndexByte(prefix, ':')
		if bracket := strings.IndexByte(prefix, ']'); bracket >= 0 {
			hostEnd = -1
			if bracket+1 < len(prefix) && prefix[bracket+1] == ':' {
				hostEnd = bracket + 1
			}
		}
		if hostEnd > 0 {
			normalized = normalized[hostEnd+1:]
		}
	}
	if drive || runtime.GOOS == "windows" || strings.Contains(target, `\`) {
		parts := strings.Split(normalized, "/")
		for i, part := range parts {
			part = strings.TrimRight(part, " ")
			if part != "." && part != ".." {
				part = strings.TrimRight(part, " .")
			}
			parts[i] = part
		}
		normalized = strings.Join(parts, "/")
	}
	normalized = macAliases(path.Clean(normalized))
	parts := strings.Split(strings.TrimPrefix(normalized, "/"), "/")
	for i, part := range parts {
		if part == "gcloud" && i > 0 && parts[i-1] == ".config" {
			return true
		}
		switch part {
		case ".ssh", ".aws", ".azure", ".kube", ".gnupg", ".codex", ".cvkeharness", ".docker":
			return true
		}
	}
	base := parts[len(parts)-1]
	switch base {
	case ".netrc", ".pgpass", ".npmrc", ".env", ".git-credentials", ".vault-token",
		"id_rsa", "id_ed25519", "id_ecdsa", ".bash_history", ".zsh_history":
		return true
	}
	if strings.HasPrefix(base, ".env.") {
		switch path.Ext(base) {
		case ".example", ".sample", ".template":
			return false
		default:
			return true
		}
	}
	switch path.Ext(base) {
	case ".pem", ".key", ".p12", ".pfx":
		return true
	}
	return (len(parts) == 2 && parts[0] == "etc" && (base == "shadow" || base == "gshadow")) ||
		(parts[0] == "proc" && base == "environ" && (len(parts) == 3 || len(parts) == 5 && parts[2] == "task"))
}

type replacements struct {
	out  strings.Builder
	last int
}

func (r *replacements) add(s string, start, end int, value string) {
	if s[start:end] == value {
		return
	}
	r.out.WriteString(s[r.last:start])
	r.out.WriteString(value)
	r.last = end
}

func (r *replacements) finish(s string) string {
	if r.last == 0 {
		return s
	}
	r.out.WriteString(s[r.last:])
	return r.out.String()
}
