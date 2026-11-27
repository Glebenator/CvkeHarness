// Normalizes path names with Unicode NFKC case folding and strips macOS volume/private aliases.

package secrets

import (
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

func FoldName(s string) string {
	if ascii(s) {
		return strings.ToLower(s)
	}
	return norm.NFKC.String(cases.Fold().String(norm.NFKC.String(s)))
}

func PathKey(p string) string { return macAliases(FoldName(p)) }

func macAliases(k string) string {
	if !strings.HasPrefix(k, "/") {
		return k
	}
	if rest, ok := cutDir(k, "/system/volumes/data"); ok {
		k = rest
	}
	for _, alias := range []string{"/private/etc", "/private/var", "/private/tmp"} {
		if _, ok := cutDir(k, alias); ok {
			return k[len("/private"):]
		}
	}
	return k
}

func cutDir(p, dir string) (string, bool) {
	if p == dir {
		return "/", true
	}
	if strings.HasPrefix(p, dir+"/") {
		return p[len(dir):], true
	}
	return "", false
}

func Confusable(s string) bool {
	if ascii(s) {
		return false
	}
	var lowered strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		lowered.WriteRune(r)
	}
	return FoldName(s) != lowered.String()
}

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
