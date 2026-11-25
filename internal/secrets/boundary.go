package secrets

import (
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

type literalSet struct {
	values   map[string]struct{}
	replacer *strings.Replacer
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

// RegisterLiteral adds a nonempty secret to process-wide masking before it
// is used. Registrations are retained for the life of the process so older
// values remain masked after rotation. It is safe to call concurrently.
func RegisterLiteral(value string) {
	if value == "" || value == redacted {
		return
	}
	registerMu.Lock()
	defer registerMu.Unlock()
	current := literals.Load()
	if current.contains(value) {
		return
	}
	registered := map[string]struct{}{value: {}}
	if current != nil {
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
	literals.Store(&literalSet{values: registered, replacer: strings.NewReplacer(pairs...)})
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
