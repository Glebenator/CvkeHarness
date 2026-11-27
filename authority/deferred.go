// Prepares and consumes grants for approvals that resume from the queue.

package authority

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/glebenator/cvkeharness/state"
)

func PrepareDeferredGrant(ctx context.Context, auth Authority, digest, policyHash string, expires time.Time) (Grant, state.Step, error) {
	a, ok := auth.(*localAuthority)
	if !ok {
		return Grant{}, nil, errors.New("authority: deferred grants require the local authority")
	}
	if err := ctx.Err(); err != nil {
		return Grant{}, nil, err
	}
	if policyHash == "" || a.Policy().Hash != policyHash {
		return Grant{}, nil, errors.New("authority: policy changed while approving the request")
	}
	raw, err := hex.DecodeString(digest)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != digest {
		return Grant{}, nil, errors.New("authority: invalid deferred scope digest")
	}
	now := a.now().UTC()
	expires = expires.UTC()
	if !expires.After(now) || expires.Sub(now) > MaxGrantTTL {
		return Grant{}, nil, errors.New("authority: deferred approval expired or exceeds the grant lifetime")
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	g := Grant{ID: hex.EncodeToString(nonce[:]), Digest: digest, IssuedAt: now, ExpiresAt: expires}
	row := grantRow{id: g.ID, issuedAt: now.UnixNano(), expiresAt: expires.UnixNano()}
	return g, func(ctx context.Context, tx *state.Tx) error {
		if !a.now().Before(expires) {
			return errors.New("authority: deferred approval expired")
		}
		_, err := tx.Exec(ctx, `INSERT INTO authority_grants(id,scope_digest,issued_at,expires_at,consumed,mac)
			VALUES(?,?,?,?,0,?)`, row.id, digest, row.issuedAt, row.expiresAt, a.grantMAC(digest, row))
		return err
	}, nil
}

func ConsumeDeferredGrant(ctx context.Context, auth Authority, scope GrantScope, id string) (bool, error) {
	a, ok := auth.(*localAuthority)
	if !ok || !validGrantID(id) {
		return false, errors.New("authority: invalid deferred grant")
	}
	return a.consumeGrant(ctx, scope, id)
}
