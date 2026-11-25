package secrets

import (
	"path"
	"regexp"
	"runtime"
	"strings"
)

const redacted = "REDACTED"

var (
	privateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	// Provider prefixes and minimum payload lengths carry more evidence than
	// a generic field name, bare URL userinfo, or an opaque header value.
	providerToken  = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[A-Z0-9]{16}\b|(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox(?:[aboprs]|e(?:\.xox[aboprs])?)-[A-Za-z0-9-]{12,}|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}|AIza[A-Za-z0-9_-]{35,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|sk-(?:or-v1-)?[A-Za-z0-9_-]{20,}|tvly-[A-Za-z0-9_-]{16,})`)
	uriCredentials = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://([^:/@?#\s"'<>]*:[^/@?#\s"'<>]*)@`)
	authHeader     = regexp.MustCompile(`(?i)\bauthorization[ \t]*:[ \t]*(?:basic|bearer)[ \t]+([a-z0-9._~+/=-]+)`)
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
	return privateKey.MatchString(s) || providerToken.MatchString(s)
}

func maskText(s string, snapshot *literalSet) string {
	if snapshot.contains(s) {
		return redacted
	}
	if strings.Contains(s, "-----BEGIN ") {
		s = privateKey.ReplaceAllString(s, redacted)
	}
	if strings.Contains(s, "://") {
		s = redactCapture(s, uriCredentials)
	}
	if strings.IndexAny(s, ":=") >= 0 {
		s = redactCapture(s, authHeader)
		s = maskAssignments(s)
	}
	s = providerToken.ReplaceAllString(s, redacted)
	if snapshot != nil {
		s = snapshot.replacer.Replace(s)
	}
	return s
}

func redactCapture(s string, pattern *regexp.Regexp) string {
	var out replacements
	for _, match := range pattern.FindAllStringSubmatchIndex(s, -1) {
		out.add(s, match[2], match[3], redacted)
	}
	return out.finish(s)
}

// IsCredentialTarget reports whether a normalized path names a credential
// store. It accepts local or remote path syntax and does no filesystem IO.
// Callers should also check the symlink-resolved path when available.
func IsCredentialTarget(target string) bool {
	normalized := strings.ReplaceAll(target, `\`, "/")
	windows := runtime.GOOS == "windows" || strings.Contains(target, `\`) || (len(normalized) >= 2 && normalized[1] == ':')
	if windows {
		normalized = strings.ToLower(normalized)
		if len(normalized) >= 2 && normalized[1] == ':' {
			normalized = normalized[2:]
		}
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
	normalized = path.Clean(normalized)
	parts := strings.Split(strings.TrimPrefix(normalized, "/"), "/")
	for _, part := range parts {
		switch part {
		case ".ssh", ".aws", ".azure", ".kube", ".gnupg", ".codex", ".cvkeharness", ".docker":
			return true
		}
	}
	switch parts[len(parts)-1] {
	case ".netrc", ".pgpass", ".npmrc", ".env":
		return true
	}
	return strings.HasSuffix(normalized, ".pem") || strings.HasSuffix(normalized, ".key") ||
		(len(parts) == 2 && parts[0] == "etc" && parts[1] == "shadow") ||
		(len(parts) == 3 && parts[0] == "proc" && parts[2] == "environ")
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
