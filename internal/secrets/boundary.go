// Registers known secret literals in multiple encodings and writes masked output streams.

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
	maxLen    int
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

func ValidLiteral(value string) bool {
	return len(value) >= 6 && value != redacted
}

func RegisterLiteral(value string) bool {
	if !ValidLiteral(value) {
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
		base64.StdEncoding.EncodeToString([]byte(value)): {},
	}
	if current != nil {
		maps.Copy(originals, current.originals)
		maps.Copy(registered, current.values)
	}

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

func MaxLiteralLen() int {
	if l := literals.Load(); l != nil {
		return l.maxLen
	}
	return 0
}

func WriteMasked(dst io.Writer, record []byte) error {
	masked := Mask(string(record))
	n, err := io.WriteString(dst, masked)
	if err == nil && n != len(masked) {
		return io.ErrShortWrite
	}
	return err
}
