package authority

import (
	"context"
	"testing"
	"time"
)

func TestRevokeGrantMakesItUnconsumable(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	scope := testScope()
	grant := mint(t, a, scope, time.Minute)

	if err := a.RevokeGrant(context.Background(), grant.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := a.ConsumeGrant(context.Background(), scope); err != nil || ok {
		t.Fatalf("revoked grant consumed: %v %v", ok, err)
	}
	if !a.spent.contains(grant.ID) {
		t.Fatal("revoked grant not in the in-memory spent set")
	}
	// The row was re-signed in its consumed state, so the MAC still verifies.
	var consumed int
	var mac string
	if err := store.QueryRow(context.Background(), `SELECT consumed, mac FROM authority_grants WHERE id = ?`, grant.ID).Scan(&consumed, &mac); err != nil {
		t.Fatal(err)
	}
	row := grantRow{id: grant.ID, issuedAt: grant.IssuedAt.UnixNano(), expiresAt: grant.ExpiresAt.UnixNano(), consumed: true}
	if consumed != 1 || mac != a.grantMAC(grant.Digest, row) {
		t.Fatalf("revoked row: consumed=%d mac ok=%v", consumed, mac == a.grantMAC(grant.Digest, row))
	}

	// Revoking again, a consumed grant, an unknown one: no-ops, no error.
	if err := a.RevokeGrant(context.Background(), grant.ID); err != nil {
		t.Fatal(err)
	}
	other := mint(t, a, scope, time.Minute)
	if ok, err := a.ConsumeGrant(context.Background(), scope); err != nil || !ok {
		t.Fatalf("fresh grant: %v %v", ok, err)
	}
	if err := a.RevokeGrant(context.Background(), other.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.RevokeGrant(context.Background(), "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if err := a.RevokeGrant(context.Background(), "not-a-grant-id"); err == nil {
		t.Fatal("malformed grant id accepted")
	}
	// A cancelled caller still revokes: revocation only ever tightens.
	third := mint(t, a, scope, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.RevokeGrant(ctx, third.ID); err != nil {
		t.Fatal(err)
	}
	if ok, _ := a.ConsumeGrant(context.Background(), scope); ok {
		t.Fatal("grant revoked with a cancelled context was consumed")
	}
	events := readAudit(t, store)
	revoked := 0
	for _, e := range events {
		if e.Kind == AuditGrantRevoked {
			revoked++
		}
	}
	if revoked != 2 {
		t.Fatalf("want 2 grant.revoked events (only real revocations), got %d: %+v", revoked, events)
	}
}
