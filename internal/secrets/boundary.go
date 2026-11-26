package secrets

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

type literalSet struct {
	originals map[string]struct{}
	values    map[string]struct{}
	replacer  *strings.Replacer
	// maxLen is the byte length of the longest registered form.
	maxLen int
}

func (l *literalSet) contains(s string) bool {
	if l == nil {
		return false
	}
	_, ok := l.values[s]
	return ok
}

var literals atomic.Pointer[literalSet]
var registerMu sync.Mutex

// RegisterLiteral adds a secret and its common encoded forms to process-wide
// masking. It reports false for values shorter than six bytes or equal to the
// mask marker. Registrations remain active after rotation. It is safe to call
// concurrently.
func RegisterLiteral(value string) bool {
	if len(value) < 6 || value == redacted {
		return false
	}
	registerMu.Lock()
	defer registerMu.Unlock()
	current := literals.Load()
	if current != nil {
		if _, ok := current.originals[value]; ok {
			return true
		}
	}
	originals := map[string]struct{}{value: {}}
	encoded, _ := json.Marshal(value)
	registered := map[string]struct{}{
		value:                               {},
		string(encoded[1 : len(encoded)-1]): {},
		url.QueryEscape(value):              {},
		url.PathEscape(value):               {},
		// encoding/json uses standard base64 for nested []byte in log attrs.
		base64.StdEncoding.EncodeToString([]byte(value)): {},
	}
	if current != nil {
		maps.Copy(originals, current.originals)
		maps.Copy(registered, current.values)
	}

	// Prefer the longest literal when credentials share a prefix. Keep
	// existing markers stable even if a registration is part of a marker.
	values := []string{redacted}
	for value := range registered {
		values = append(values, value)
	}
	slices.SortFunc(values, func(a, b string) int { return len(b) - len(a) })
	pairs := make([]string, 0, len(values)*2)
	for _, value := range values {
		pairs = append(pairs, value, redacted)
	}
	literals.Store(&literalSet{originals: originals, values: registered, replacer: strings.NewReplacer(pairs...), maxLen: len(values[0])})
	return true
}

// MaxLiteralLen returns the byte length of the longest registered literal
// form (0 when none is registered). A streaming writer that emits text in
// pieces must hold back at least this many trailing bytes, so a literal
// arriving across two pieces is masked whole.
func MaxLiteralLen() int {
	if l := literals.Load(); l != nil {
		return l.maxLen
	}
	return 0
}

// WriteMasked masks and writes one complete record, such as a prompt dump.
// Supply the full record in one call so multiline and escaped secrets are
// visible to the masker before any bytes reach dst.
func WriteMasked(dst io.Writer, record []byte) error {
	masked := Mask(string(record))
	n, err := io.WriteString(dst, masked)
	if err == nil && n != len(masked) {
		return io.ErrShortWrite
	}
	return err
}
