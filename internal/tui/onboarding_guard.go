package tui

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

// Onboarding text fields only ever hold references to a secret (a variable
// name, a path, a Keychain item) or plain settings. Each edit is checked
// on the RAW key text before editTextField strips control characters or
// truncates, so a key cannot slip in by being pasted after a newline, past
// the length cap, or onto the end of a pre-filled name.

var (
	envNameRe      = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	keychainPartRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
)

type onboardField int

const (
	fieldURL onboardField = iota
	fieldEnv
	fieldFile
	fieldKeychain
	fieldModel
)

func (f onboardField) want() string {
	switch f {
	case fieldURL:
		return "a URL"
	case fieldEnv:
		return "the environment variable name"
	case fieldFile:
		return "the path to a 0600 file holding the key"
	case fieldKeychain:
		return "service/account"
	default:
		return "a model ID"
	}
}

// secretLike reports whether s must never be stored in a field: a
// high-confidence secret or a high-entropy token.
func secretLike(s string) bool { return secrets.PolicyTrigger(s) || looksLikeToken(s) }

// fieldSecretLike is secretLike, except that a URL's path is not checked:
// path segments name accounts and gateways (a Cloudflare AI Gateway URL
// carries a 32-hex account ID), while credentials ride in the userinfo or
// the query.
func fieldSecretLike(s string, kind onboardField) bool {
	if kind != fieldURL {
		return secretLike(s)
	}
	if secrets.PolicyTrigger(s) {
		return true
	}
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" {
		return looksLikeToken(s)
	}
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword || secretLike(u.User.Username()) {
			return true
		}
	}
	for key, values := range u.Query() {
		for _, v := range append(values, key) {
			if secretLike(v) {
				return true
			}
		}
	}
	return secretLike(u.Fragment)
}

// looksLikeToken is a conservative check for opaque credentials that the
// secret patterns do not name (gsk_…, xai-…, hex, base64 blobs). Names,
// paths and model IDs are made of words joined by / _ - . @ :, so only a
// long unbroken run counts: one carrying base64 padding characters, or one
// that mixes letters and digits in runs as short as random text has
// (CamelCase words and a numeric suffix make long runs). A long bare
// base64 string with all three classes is judged the same way.
func looksLikeToken(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 20 {
		return false
	}
	if !strings.HasPrefix(s, "/") && len(s) >= 30 && onlyBase64(s) {
		if lower, upper, digit := classes(s); lower && upper && digit && meanRun(s) <= maxTokenRun {
			return true
		}
	}
	for _, seg := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune("/_-.@:", r) || unicode.IsSpace(r) }) {
		if len(seg) < 20 {
			continue
		}
		if strings.ContainsAny(seg, "+=") {
			return true
		}
		if lower, upper, digit := classes(seg); digit && (lower || upper) && meanRun(seg) <= maxTokenRun {
			return true
		}
	}
	return false
}

// maxTokenRun is the longest mean character-class run treated as random:
// random base62 or hex averages about 1.6–2.4, words 4 or more.
const maxTokenRun = 2.6

// meanRun is the mean length of the runs of same-class characters (lower,
// upper, digit, other) in s.
func meanRun(s string) float64 {
	class := func(r rune) int {
		switch {
		case r >= 'a' && r <= 'z':
			return 0
		case r >= 'A' && r <= 'Z':
			return 1
		case r >= '0' && r <= '9':
			return 2
		}
		return 3
	}
	rs := []rune(s)
	if len(rs) == 0 {
		return 0
	}
	runs := 1
	for i := 1; i < len(rs); i++ {
		if class(rs[i]) != class(rs[i-1]) {
			runs++
		}
	}
	return float64(len(rs)) / float64(runs)
}

func onlyBase64(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '=') {
			return false
		}
	}
	return true
}

func classes(s string) (lower, upper, digit bool) {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		}
	}
	return lower, upper, digit
}

// editField applies one key to an onboarding field. It reports whether the
// field changed (or was cleared by a refusal).
func (v *OnboardingView) editField(ptr *string, k tea.KeyMsg, maxLen int, kind onboardField) bool {
	if k.Type == tea.KeyRunes {
		raw := string(k.Runes)
		if fieldSecretLike(raw, kind) {
			v.refuseSecret(ptr, kind)
			return true
		}
		if k.Paste && strings.ContainsAny(raw, "\r\n") {
			*ptr, v.stepErr = "", "Paste a single line ("+kind.want()+"). The field was cleared."
			return true
		}
		if k.Paste && kind == fieldEnv {
			// A paste replaces the pre-filled name and must be a name.
			name := strings.TrimPrefix(strings.TrimSpace(raw), "env://")
			if !envNameRe.MatchString(name) {
				*ptr, v.stepErr = "", "Paste only the variable name: a capital letter, then capitals, digits or _ (for example OPENAI_API_KEY). The field was cleared."
				return true
			}
			*ptr, v.stepErr = name, ""
			return true
		}
	}
	if !editTextField(ptr, k, maxLen) {
		return false
	}
	if fieldSecretLike(*ptr, kind) {
		v.refuseSecret(ptr, kind)
		return true
	}
	v.stepErr = ""
	return true
}

func (v *OnboardingView) refuseSecret(ptr *string, kind onboardField) {
	*ptr = ""
	v.stepErr = "That looks like an API key. CvkeHarness never stores raw keys — enter " + kind.want() + " instead. The field was cleared."
}
