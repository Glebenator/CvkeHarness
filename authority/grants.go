// Signs, issues, consumes, and revokes grants bound to a tool scope and policy.

package authority

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/state"
)

const MaxGrantTTL = 15 * time.Minute

const grantRetention = time.Hour

const maxTamperEvents = 16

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

type suspectRow struct {
	id, reason string
}

func writeField(h hash.Hash, value []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	h.Write(size[:])
	h.Write(value)
}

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

func (a *localAuthority) currentScopeDigest(scope GrantScope) (string, error) {
	policyHash := a.Policy().Hash
	if policyHash == "" {
		return "", errors.New("effective policy is unavailable")
	}
	return a.scopeDigest(scope, policyHash), nil
}

func (a *localAuthority) ScopeDigest(ctx context.Context, scope GrantScope) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	digest, err := a.currentScopeDigest(scope)
	if err != nil {
		return "", fmt.Errorf("authority: scope digest: %w", err)
	}
	return digest, nil
}

func (a *localAuthority) MintGrant(ctx context.Context, scope GrantScope, ttl time.Duration) (Grant, error) {
	if ttl <= 0 || ttl > MaxGrantTTL {
		return Grant{}, fmt.Errorf("authority: grant lifetime must be positive and at most %s", MaxGrantTTL)
	}
	scopeDigest, err := a.currentScopeDigest(scope)
	if err != nil {
		return Grant{}, fmt.Errorf("authority: %w", err)
	}

	var nonce [16]byte
	rand.Read(nonce[:])
	now := a.now().UTC()
	grant := Grant{
		ID:        hex.EncodeToString(nonce[:]),
		Digest:    scopeDigest,
		IssuedAt:  now,
		ExpiresAt: now.Add(ttl),
	}
	row := grantRow{id: grant.ID, issuedAt: now.UnixNano(), expiresAt: grant.ExpiresAt.UnixNano()}
	err = a.store.InTx(ctx, func(tx *state.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM authority_grants WHERE expires_at < ?`,
			now.Add(-grantRetention).UnixNano()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO authority_grants (id, scope_digest, issued_at, expires_at, consumed, mac)
			VALUES (?, ?, ?, ?, 0, ?)`, row.id, scopeDigest, row.issuedAt, row.expiresAt, a.grantMAC(scopeDigest, row))
		return err
	})
	if err != nil {
		return Grant{}, fmt.Errorf("authority: record grant: %w", err)
	}
	a.auditAutomatic(ctx, AuditEvent{Kind: AuditGrantMinted, ActionKind: scope.ActionKind, Target: scope.Host, GrantID: grant.ID})
	return grant, nil
}

func (a *localAuthority) ConsumeGrant(ctx context.Context, scope GrantScope) (bool, error) {
	return a.consumeGrant(ctx, scope, "")
}

func (a *localAuthority) consumeGrant(ctx context.Context, scope GrantScope, id string) (bool, error) {
	scopeDigest, err := a.currentScopeDigest(scope)
	if err != nil {
		return false, fmt.Errorf("authority: consume grant: %w", err)
	}
	now := a.now().UnixNano()
	var consumed grantRow
	var suspects []suspectRow
	err = a.store.InTx(ctx, func(tx *state.Tx) error {
		row, bad, err := a.findGrant(ctx, tx, scopeDigest, now, id)
		suspects = bad
		if err != nil || row.id == "" {
			return err
		}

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
		consumed = row
		return nil
	})
	if err == nil && consumed.id != "" {
		a.spent.add(consumed.id, consumed.expiresAt, now)
	}
	a.auditAutomatic(ctx, tamperEvents(suspects)...)
	if err != nil {
		return false, fmt.Errorf("authority: consume grant: %w", err)
	}
	if consumed.id == "" {
		return false, nil
	}
	a.auditAutomatic(ctx, AuditEvent{Kind: AuditGrantConsumed, ActionKind: scope.ActionKind, Target: scope.Host, GrantID: consumed.id})
	return true, nil
}

const revokeTimeout = 5 * time.Second

func validGrantID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}

func (a *localAuthority) RevokeGrant(ctx context.Context, grantID string) error {
	if !validGrantID(grantID) {
		return errors.New("authority: revoke grant: malformed grant id")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
	defer cancel()
	now := a.now().UnixNano()
	var revoked grantRow
	var suspects []suspectRow
	err := a.store.InTx(ctx, func(tx *state.Tx) error {
		var row grantRow
		var scopeDigest string
		err := tx.QueryRow(ctx, `
			SELECT scope_digest, issued_at, expires_at, consumed, mac FROM authority_grants WHERE id = ?`, grantID).
			Scan(&scopeDigest, &row.issuedAt, &row.expiresAt, &row.consumed, &row.mac)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		row.id = grantID
		if row.consumed || row.expiresAt <= now {
			return nil
		}
		if !hmac.Equal([]byte(a.grantMAC(scopeDigest, row)), []byte(row.mac)) {
			suspects = append(suspects, suspectRow{row.id, "row MAC verification failed"})
			return nil
		}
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
			return fmt.Errorf("expected to revoke one grant, updated %d", count)
		}
		revoked = row
		return nil
	})
	a.auditAutomatic(ctx, tamperEvents(suspects)...)
	if err != nil {
		a.spent.add(grantID, now+int64(MaxGrantTTL), now)
		return fmt.Errorf("authority: revoke grant: %w", err)
	}
	if revoked.id == "" {
		return nil
	}
	a.spent.add(revoked.id, revoked.expiresAt, now)
	a.auditAutomatic(ctx, AuditEvent{Kind: AuditGrantRevoked, GrantID: revoked.id})
	return nil
}

func (a *localAuthority) findGrant(ctx context.Context, tx *state.Tx, scopeDigest string, now int64, id string) (grantRow, []suspectRow, error) {
	rows, err := tx.Query(ctx, `
		SELECT id, issued_at, expires_at, consumed, mac FROM authority_grants
		WHERE scope_digest = ? AND consumed = 0 AND issued_at <= ? AND expires_at > ?
		AND (? = '' OR id = ?) ORDER BY expires_at, id`, scopeDigest, now, now, id, id)
	if err != nil {
		return grantRow{}, nil, err
	}
	defer rows.Close()
	var suspects []suspectRow
	for rows.Next() {
		var row grantRow
		if err := rows.Scan(&row.id, &row.issuedAt, &row.expiresAt, &row.consumed, &row.mac); err != nil {
			return grantRow{}, suspects, err
		}
		switch {
		case !hmac.Equal([]byte(a.grantMAC(scopeDigest, row)), []byte(row.mac)):
			suspects = append(suspects, suspectRow{row.id, "row MAC verification failed"})
		case a.spent.contains(row.id):
			suspects = append(suspects, suspectRow{row.id, "spent grant row restored"})
		default:
			return row, suspects, nil
		}
	}
	return grantRow{}, suspects, rows.Err()
}

func tamperEvents(suspects []suspectRow) []AuditEvent {
	var events []AuditEvent
	for i, suspect := range suspects {
		if i == maxTamperEvents {
			events = append(events, AuditEvent{
				Kind:   AuditGrantTamper,
				Reason: fmt.Sprintf("%d more grant rows refused", len(suspects)-i),
			})
			break
		}
		events = append(events, AuditEvent{Kind: AuditGrantTamper, GrantID: suspect.id, Reason: suspect.reason})
	}
	return events
}
