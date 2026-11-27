// Tests that structured JSON logs mask secrets inside nested byte-slice attributes.

package log

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

func TestNestedByteAttributesAreMasked(t *testing.T) {
	const secret = "opaque binary fixture"
	var buf bytes.Buffer
	logger := New(&buf, nil).With("object", struct {
		Parts map[string][]byte `json:"parts"`
	}{map[string][]byte{"sensitive": []byte(secret), "plain": []byte("hello")}})
	secrets.RegisterLiteral(secret)
	logger.Info("record")

	var record struct {
		Object struct {
			Parts map[string]string
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if sensitive, plain := record.Object.Parts["sensitive"], record.Object.Parts["plain"]; sensitive != "REDACTED" || plain != "aGVsbG8=" {
		t.Errorf("sensitive = %q, plain = %q", sensitive, plain)
	}
}
