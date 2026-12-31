// Signs and verifies record fields with domain-specific message authentication codes.

package authority

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

func (a *localAuthority) RecordMAC(ctx context.Context, domain string, fields [][]byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if domain == "" {
		return nil, errors.New("authority: record MAC domain is required")
	}
	h := hmac.New(sha256.New, a.key[:])
	writeField(h, []byte("cvkeharness/record/v1"))
	writeField(h, []byte(domain))
	for _, field := range fields {
		writeField(h, field)
	}
	return h.Sum(nil), nil
}

func (a *localAuthority) VerifyRecordMAC(ctx context.Context, domain string, fields [][]byte, mac []byte) (bool, error) {
	expected, err := a.RecordMAC(ctx, domain, fields)
	return err == nil && hmac.Equal(expected, mac), err
}
