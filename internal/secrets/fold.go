package secrets

import (
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// FoldName returns the matching form of a path or file name: Unicode NFKC,
// then full case folding, then NFKC again. Case-insensitive volumes (APFS,
// NTFS) open the same file for spellings that only differ this way: U+017F
// (long s) opens "s", U+00DF (sharp s) "ss", the "st" ligatures "st", the
// Kelvin sign "k". Every name-based protection compares folded forms, on
// every OS, so a spelling never matches less on Linux than it would on a
// Mac. The result is a comparison key, not a displayable path.
func FoldName(s string) string {
	if ascii(s) {
		return strings.ToLower(s)
	}
	// A Caser is stateful, so each call gets its own.
	return norm.NFKC.String(cases.Fold().String(norm.NFKC.String(s)))
}

// PathKey returns FoldName(p) with the macOS spellings of one location made
// equal: a leading /System/Volumes/Data (the data-volume firmlink root) is
// removed, then /private/etc, /private/var and /private/tmp lose their
// /private prefix. It applies the rule on every OS because a lexical path may
// name a macOS host (remote reads, tests); elsewhere those spellings are
// merely unusual. p should be a cleaned slash path; relative paths are only
// folded.
func PathKey(p string) string { return macAliases(FoldName(p)) }

// macAliases applies PathKey's alias rule to an already folded path.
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

// cutDir removes dir from the front of p when p is dir or beneath it,
// returning "/" for p == dir.
func cutDir(p, dir string) (string, bool) {
	if p == dir {
		return "/", true
	}
	if strings.HasPrefix(p, dir+"/") {
		return p[len(dir):], true
	}
	return "", false
}

// Confusable reports whether s contains non-ASCII text whose folded form
// differs from s with only its ASCII letters lowered: an upper-case or
// compatibility character, a decomposed accent, a ligature. Such a name may
// open a different file than its literal spelling suggests, so the shell
// classifier never auto-allows a path operand for which this is true.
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
