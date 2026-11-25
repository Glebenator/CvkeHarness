// Package log emits structured logs through the shared secret-masking boundary.
package log

import (
	"io"
	"log/slog"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

// New returns a logger that masks each complete JSON record. This includes
// messages, groups, pre-bound attributes, and structured or error values
// rendered by slog, including registered secrets in base64-encoded bytes.
// As with slog.NewJSONHandler, a write error is handled by the logger.
func New(dst io.Writer, opts *slog.HandlerOptions) *slog.Logger {
	var options slog.HandlerOptions
	if opts != nil {
		options = *opts
	}
	replace := options.ReplaceAttr
	options.ReplaceAttr = func(groups []string, a slog.Attr) slog.Attr {
		if replace != nil {
			a = replace(groups, a)
		}
		if data, ok := a.Value.Any().([]byte); ok {
			a.Value = slog.StringValue(string(data))
		}
		return a
	}
	return slog.New(slog.NewJSONHandler(maskedRecords{dst}, &options))
}

// slog's JSON handler serializes concurrent calls and writes one record at a time.
type maskedRecords struct{ dst io.Writer }

func (w maskedRecords) Write(record []byte) (int, error) {
	if err := secrets.WriteMasked(w.dst, record); err != nil {
		return 0, err
	}
	return len(record), nil
}
