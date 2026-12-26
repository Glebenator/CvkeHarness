// Detects and rejects secret-like values pasted or typed into TUI text fields.

package tui

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

var envNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

type inputField int

const (
	fieldURL inputField = iota
	fieldEnv
	fieldFile
	fieldModel
)

func (f inputField) want() string {
	switch f {
	case fieldURL:
		return "a URL"
	case fieldEnv:
		return "the environment variable name"
	case fieldFile:
		return "the path to a key file readable only by the owner (chmod 600)"
	default:
		return "a model ID"
	}
}

func secretLike(s string) bool { return secrets.PolicyTrigger(s) || looksLikeToken(s) }

func pathShaped(s string) bool {
	p := strings.TrimPrefix(strings.TrimSpace(s), "file://")
	switch {
	case strings.HasPrefix(p, "/"), strings.HasPrefix(p, `\`), strings.HasPrefix(p, "~"):
		return true
	}
	return len(p) >= 2 && p[1] == ':' && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z')
}

func fieldSecretLike(s string, kind inputField) bool {
	switch kind {
	case fieldFile:
		return !pathShaped(s) && secretLike(s)
	case fieldURL:
	default:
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
	for _, label := range strings.Split(u.Hostname(), ".") {
		if secretLike(label) {
			return true
		}
	}
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if plain, err := url.PathUnescape(seg); err == nil {
			seg = plain
		}
		if seg != "" && !opaqueID(seg) && secretLike(seg) {
			return true
		}
	}
	values, err := url.ParseQuery(u.RawQuery)
	for key, vals := range values {
		for _, v := range append(vals, key) {
			if secretLike(v) {
				return true
			}
		}
	}
	if err != nil {
		for _, part := range strings.FieldsFunc(u.RawQuery, func(r rune) bool { return r == '&' || r == ';' || r == '=' }) {
			if plain, err := url.QueryUnescape(part); err == nil {
				part = plain
			}
			if secretLike(part) {
				return true
			}
		}
	}
	return secretLike(u.Fragment)
}

var opaqueIDRe = regexp.MustCompile(`^(?:[0-9a-fA-F]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)

func opaqueID(seg string) bool { return opaqueIDRe.MatchString(seg) }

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

const maxTokenRun = 2.6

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

type refusal int

const (
	refusedNone refusal = iota
	refusedSecret
	refusedMultiline
	refusedEnvName
)

// fieldCursor counts runes to the right of the caret. Its zero value puts the
// caret after a prefilled value. Movement alone never retriggers validation.
type fieldCursor int

func (pos *fieldCursor) edit(ptr *string, k tea.KeyMsg, maxLen int, kind inputField) (bool, refusal) {
	defer func() {
		if *ptr == "" {
			*pos = 0
		}
	}()
	if k.Type == tea.KeyRunes {
		raw := string(k.Runes)
		if fieldSecretLike(raw, kind) {
			*ptr = ""
			return true, refusedSecret
		}
		if k.Paste && strings.ContainsAny(raw, "\r\n") {
			*ptr = ""
			return true, refusedMultiline
		}
		if k.Paste && kind == fieldEnv {
			name := strings.TrimPrefix(strings.TrimSpace(raw), "env://")
			if !envNameRe.MatchString(name) {
				*ptr = ""
				return true, refusedEnvName
			}
			*pos = 0
			*ptr = name
			return true, refusedNone
		}
	}
	if !pos.editTextField(ptr, k, maxLen) {
		return false, refusedNone
	}
	if fieldSecretLike(*ptr, kind) {
		*ptr = ""
		return true, refusedSecret
	}
	return true, refusedNone
}

func (pos *fieldCursor) editTextField(dst *string, k tea.KeyMsg, maxLen int) bool {
	rs := []rune(*dst)
	n := len(rs)
	*pos = min(*pos, fieldCursor(n))
	i := n - int(*pos)
	switch k.Type {
	case tea.KeyLeft:
		if i > 0 {
			*pos++
		}
	case tea.KeyRight:
		if i < n {
			*pos--
		}
	case tea.KeyHome, tea.KeyCtrlA:
		*pos = fieldCursor(n)
	case tea.KeyEnd, tea.KeyCtrlE:
		*pos = 0
	case tea.KeyCtrlU:
		*dst = ""
		return true
	case tea.KeyBackspace:
		if i > 0 {
			*dst = string(rs[:i-1]) + string(rs[i:])
			return true
		}
	case tea.KeyDelete:
		if i < n {
			*dst = string(rs[:i]) + string(rs[i+1:])
			*pos--
			return true
		}
	case tea.KeySpace, tea.KeyRunes:
		in := k.Runes
		if k.Type == tea.KeySpace {
			in = []rune{' '}
		}
		var insert strings.Builder
		for _, r := range in {
			if unicode.IsControl(r) || !utf8.ValidRune(r) {
				continue
			}
			if len(*dst)+insert.Len()+utf8.RuneLen(r) > maxLen {
				break
			}
			insert.WriteRune(r)
		}
		if insert.Len() > 0 {
			*dst = string(rs[:i]) + insert.String() + string(rs[i:])
			return true
		}
	}
	return false
}
