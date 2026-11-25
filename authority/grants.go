package authority

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"time"

	"github.com/glebenator/cvkeharness/state"
)

// MaxGrantTTL is the maximum lifetime of an approve-once grant by plan 2.7.
const MaxGrantTTL = 15 * time.Minute

// Hex constraints make the masked store reject any write whose digest was
// altered by a registered masking literal.
var grantMigration = state.Migration{
	Domain: "authority",
	Steps: []state.Step{state.SQL(
		`CREATE TABLE authority_grants (
			id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
			scope_digest TEXT NOT NULL CHECK(length(scope_digest) = 64 AND scope_digest NOT GLOB '*[^0-9a-f]*'),
			issued_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL CHECK(expires_at > issued_at),
			consumed INTEGER NOT NULL CHECK(consumed IN (0, 1)),
			mac TEXT NOT NULL CHECK(length(mac) = 64 AND mac NOT GLOB '*[^0-9a-f]*')
		) STRICT`,
		`CREATE INDEX authority_grants_pending ON authority_grants(scope_digest, expires_at, id)
			WHERE consumed = 0`,
	)},
}

type grantRow struct {
	id, mac             string
	issuedAt, expiresAt int64
	consumed            bool
}

// writeField prefixes the byte length, including for arbitrary payload bytes.
func writeField(h hash.Hash, value []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	h.Write(size[:])
	h.Write(value)
}

// scopeDigest is keyed so the index cannot be used to guess short payloads
// offline. The row MAC binds this digest to the grant's lifecycle fields.
func (a *localAuthority) scopeDigest(scope GrantScope, policyHash string) string {
	h := hmac.New(sha256.New, a.key[:])
	for _, field := range []string{
		"cvkeharness/grant-scope/v1",
		scope.AnalyzerVersion, scope.ActionKind, policyHash, scope.Host,
		scope.Principal, scope.Cwd, scope.EffectDigest,
	} {
		writeField(h, []byte(field))
	}
	writeField(h, scope.Payload)
	return hex.EncodeToString(h.Sum(nil))
}

func (a *localAuthority) grantMAC(scopeDigest string, row grantRow) string {
	h := hmac.New(sha256.New, a.key[:])
	for _, field := range []string{
		"cvkeharness/grant-row/v1",
		scopeDigest, row.id, strconv.FormatInt(row.issuedAt, 10),
		strconv.FormatInt(row.expiresAt, 10), strconv.FormatBool(row.consumed),
	} {
		writeField(h, []byte(field))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (a *localAuthority) MintGrant(ctx context.Context, scope GrantScope, ttl time.Duration) (Grant, error) {
	if ttl <= 0 || ttl > MaxGrantTTL {
		return Grant{}, fmt.Errorf("authority: grant lifetime must be positive and at most %s", MaxGrantTTL)
	}
	policyHash := a.Policy().Hash
	if policyHash == "" {
		return Grant{}, errors.New("authority: effective policy is unavailable")
	}

	var nonce [16]byte
	rand.Read(nonce[:])
	now := a.now().UTC()
	grant := Grant{
		ID:        hex.EncodeToString(nonce[:]),
		IssuedAt:  now,
		ExpiresAt: now.Add(ttl),
	}
	row := grantRow{id: grant.ID, issuedAt: now.UnixNano(), expiresAt: grant.ExpiresAt.UnixNano()}
	scopeDigest := a.scopeDigest(scope, policyHash)
	grant.Digest = a.grantMAC(scopeDigest, row)
	if _, err := a.store.Exec(ctx, `
		INSERT INTO authority_grants (id, scope_digest, issued_at, expires_at, consumed, mac)
		VALUES (?, ?, ?, ?, 0, ?)`, row.id, scopeDigest, row.issuedAt, row.expiresAt, grant.Digest); err != nil {
		return Grant{}, fmt.Errorf("authority: record grant: %w", err)
	}
	_ = a.Audit(ctx, AuditEvent{Kind: AuditGrantMinted, ActionKind: scope.ActionKind, Target: scope.Host, GrantID: grant.ID})
	return grant, nil
}

func (a *localAuthority) ConsumeGrant(ctx context.Context, scope GrantScope) (bool, error) {
	var id string
	err := a.store.InTx(ctx, func(tx *state.Tx) error {
		policyHash := a.Policy().Hash
		if policyHash == "" {
			return errors.New("effective policy is unavailable")
		}
		scopeDigest := a.scopeDigest(scope, policyHash)
		now := a.now().UnixNano()
		row, err := a.findGrant(ctx, tx, scopeDigest, now)
		if err != nil || row.id == "" {
			return err
		}

		// Re-sign the row in its consumed state. Resetting the flag alone
		// leaves a MAC that cannot authorize the grant again.
		row.consumed = true
		result, err := tx.Exec(ctx, `
			UPDATE authority_grants SET consumed = 1, mac = ?
			WHERE id = ? AND consumed = 0 AND mac = ?`,
			a.grantMAC(scopeDigest, row), row.id, row.mac)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("expected to consume one grant, updated %d", count)
		}
		id = row.id
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("authority: consume grant: %w", err)
	}
	if id == "" {
		return false, nil
	}
	_ = a.Audit(ctx, AuditEvent{Kind: AuditGrantConsumed, ActionKind: scope.ActionKind, Target: scope.Host, GrantID: id})
	return true, nil
}

func (a *localAuthority) findGrant(ctx context.Context, tx *state.Tx, scopeDigest string, now int64) (grantRow, error) {
	rows, err := tx.Query(ctx, `
		SELECT id, issued_at, expires_at, consumed, mac FROM authority_grants
		WHERE scope_digest = ? AND consumed = 0 AND issued_at <= ? AND expires_at > ?
		ORDER BY expires_at, id`, scopeDigest, now, now)
	if err != nil {
		return grantRow{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var row grantRow
		if err := rows.Scan(&row.id, &row.issuedAt, &row.expiresAt, &row.consumed, &row.mac); err != nil {
			return grantRow{}, err
		}
		if hmac.Equal([]byte(a.grantMAC(scopeDigest, row)), []byte(row.mac)) {
			return row, nil
		}
	}
	return grantRow{}, rows.Err()
}
