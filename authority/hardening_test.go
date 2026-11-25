package authority

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

func readAudit(t *testing.T, store *state.Store) []AuditEvent {
	t.Helper()
	file, err := os.Open(filepath.Join(filepath.Dir(store.Path()), auditFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var events []AuditEvent
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		var event AuditEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

func auditKinds(events []AuditEvent, kind string) []AuditEvent {
	var out []AuditEvent
	for _, event := range events {
		if event.Kind == kind {
			out = append(out, event)
		}
	}
	return out
}

func grantMACOnDisk(t *testing.T, store *state.Store, id string) string {
	t.Helper()
	var mac string
	if err := store.QueryRow(context.Background(), "SELECT mac FROM authority_grants WHERE id = ?", id).Scan(&mac); err != nil {
		t.Fatal(err)
	}
	return mac
}

func TestRestoredUnspentRowRejected(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	scope := testScope()
	g := mint(t, a, scope, MaxGrantTTL)
	unspentMAC := grantMACOnDisk(t, store, g.ID)
	assertConsumed(t, a, scope, true)

	// Roll the row back to its authentic unspent state, as a restore of an
	// older state.db would.
	tamperGrant(t, store, "consumed = 0, mac = ?", g.ID, unspentMAC)
	assertConsumed(t, a, scope, false)

	// Reopening the store and the Authority in the same process must not
	// forget the spent grant.
	reopened, err := state.Open(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	again := testAuthority(t, reopened, Options{})
	assertConsumed(t, again, scope, false)

	tampers := auditKinds(readAudit(t, store), AuditGrantTamper)
	if len(tampers) != 2 || tampers[0].GrantID != g.ID {
		t.Fatalf("grant.tamper events = %+v, want two for %s", tampers, g.ID)
	}
}

func TestSpentSetDropsExpiredEntries(t *testing.T) {
	now := testTime
	store := testStore(t)
	a := testAuthority(t, store, Options{Now: func() time.Time { return now }})
	mint(t, a, testScope(), time.Second)
	assertConsumed(t, a, testScope(), true)
	if got := a.spent.len(); got != 1 {
		t.Fatalf("spent entries = %d, want 1", got)
	}
	now = now.Add(2 * time.Second)
	mint(t, a, testScope(), time.Second)
	assertConsumed(t, a, testScope(), true)
	if got := a.spent.len(); got != 1 {
		t.Fatalf("spent entries after expiry = %d, want 1", got)
	}
}

func TestTamperedRowEmitsAudit(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	g := mint(t, a, testScope(), MaxGrantTTL)
	tamperGrant(t, store, "mac = ?", g.ID, strings.Repeat("a", 64))
	assertConsumed(t, a, testScope(), false)
	tampers := auditKinds(readAudit(t, store), AuditGrantTamper)
	if len(tampers) != 1 || tampers[0].GrantID != g.ID || tampers[0].ActionKind != "" || tampers[0].Target != "" {
		t.Fatalf("grant.tamper events = %+v", tampers)
	}
}

func TestGrantDigestIsScopeDigest(t *testing.T) {
	a := testAuthority(t, testStore(t), Options{})
	ctx := context.Background()
	scope := testScope()
	before, err := a.ScopeDigest(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	first := mint(t, a, scope, MaxGrantTTL)
	second := mint(t, a, scope, time.Minute)
	if first.Digest != before || second.Digest != before {
		t.Fatalf("digests %q, %q differ from pre-approval digest %q", first.Digest, second.Digest, before)
	}
	other := testScope()
	other.Payload = []byte("other payload")
	if d, err := a.ScopeDigest(ctx, other); err != nil || d == before {
		t.Fatalf("different payload digest = %q, %v", d, err)
	}

	var policy atomic.Pointer[securitypolicy.EffectivePolicy]
	p := testPolicy(t, securitypolicy.ProfileReasonable)
	policy.Store(&p)
	live := testAuthority(t, testStore(t), Options{PolicyLoader: func() securitypolicy.EffectivePolicy { return *policy.Load() }})
	policy.Store(&securitypolicy.EffectivePolicy{})
	if _, err := live.ScopeDigest(ctx, scope); err == nil {
		t.Fatal("ScopeDigest without a policy succeeded")
	}
}

func TestConsumeFailsClosedWithoutPolicy(t *testing.T) {
	p := testPolicy(t, securitypolicy.ProfileReasonable)
	var current atomic.Pointer[securitypolicy.EffectivePolicy]
	current.Store(&p)
	a := testAuthority(t, testStore(t), Options{PolicyLoader: func() securitypolicy.EffectivePolicy { return *current.Load() }})
	mint(t, a, testScope(), MaxGrantTTL)
	current.Store(&securitypolicy.EffectivePolicy{})
	if ok, err := a.ConsumeGrant(context.Background(), testScope()); ok || err == nil {
		t.Fatalf("ConsumeGrant without policy = %v, %v, want false, error", ok, err)
	}
	if _, err := a.MintGrant(context.Background(), testScope(), MaxGrantTTL); err == nil {
		t.Fatal("MintGrant without policy succeeded")
	}
	current.Store(&p)
	assertConsumed(t, a, testScope(), true)
}

func TestMintPrunesExpiredRows(t *testing.T) {
	now := testTime
	store := testStore(t)
	a := testAuthority(t, store, Options{Now: func() time.Time { return now }})
	old := mint(t, a, testScope(), time.Second)
	now = now.Add(time.Second + grantRetention - time.Nanosecond)
	mint(t, a, testScope(), time.Second)
	count := func() (n int) {
		if err := store.QueryRow(context.Background(), "SELECT count(*) FROM authority_grants").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := count(); got != 2 {
		t.Fatalf("rows within retention = %d, want 2", got)
	}
	now = now.Add(2 * time.Nanosecond)
	mint(t, a, testScope(), time.Second)
	if got := count(); got != 2 {
		t.Fatalf("rows after pruning = %d, want 2", got)
	}
	var id string
	err := store.QueryRow(context.Background(), "SELECT id FROM authority_grants WHERE id = ?", old.ID).Scan(&id)
	if err == nil {
		t.Fatal("expired grant row was not pruned")
	}
}

func TestAutomaticAuditIgnoresCallerCancellation(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.auditAutomatic(ctx, AuditEvent{Kind: AuditGrantConsumed, GrantID: "cancelled-caller"})
	events := auditKinds(readAudit(t, store), AuditGrantConsumed)
	if len(events) != 1 || events[0].GrantID != "cancelled-caller" {
		t.Fatalf("automatic audit after cancellation = %+v", events)
	}
	if n, err := a.AuditFailures(); n != 0 || err != nil {
		t.Fatalf("AuditFailures = %d, %v", n, err)
	}
}

func TestAuditCapsLongFields(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	long := strings.Repeat("é", 300<<10)
	if err := a.Audit(context.Background(), AuditEvent{Kind: AuditToolDenied, Reason: long}); err != nil {
		t.Fatal(err)
	}
	events := readAudit(t, store)
	if len(events) != 1 {
		t.Fatalf("events = %d", len(events))
	}
	reason := events[0].Reason
	if len(reason) > maxAuditField || !strings.HasSuffix(reason, auditTruncated) || !strings.HasPrefix(reason, "éé") {
		t.Fatalf("capped reason has %d bytes, suffix ok %v", len(reason), strings.HasSuffix(reason, auditTruncated))
	}
}

func TestAutomaticAuditFailureIsCounted(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	if err := os.Mkdir(filepath.Join(filepath.Dir(store.Path()), auditFile), 0o700); err != nil {
		t.Fatal(err)
	}
	var reporter AuditFailureReporter = a
	mint(t, a, testScope(), MaxGrantTTL)
	assertConsumed(t, a, testScope(), true)
	if n, err := reporter.AuditFailures(); n != 2 || err == nil {
		t.Fatalf("AuditFailures = %d, %v, want 2, error", n, err)
	}
}
