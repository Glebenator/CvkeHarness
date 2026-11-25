package authority

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

var testTime = time.Date(2026, 1, 1, 12, 0, 0, 123, time.UTC)

func testStore(t *testing.T) *state.Store {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store
}

func testPolicy(t *testing.T, profile securitypolicy.Profile) securitypolicy.EffectivePolicy {
	t.Helper()
	policy, err := securitypolicy.Resolve(&securitypolicy.Selection{Version: securitypolicy.SchemaVersion, Profile: profile})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func testAuthority(t *testing.T, store *state.Store, opts Options) *localAuthority {
	t.Helper()
	if opts.Policy.Hash == "" && opts.PolicyLoader == nil {
		opts.Policy = testPolicy(t, securitypolicy.ProfileReasonable)
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return testTime }
	}
	a, err := New(context.Background(), store, opts)
	if err != nil {
		t.Fatal(err)
	}
	local := a.(*localAuthority)
	local.journalSocket = filepath.Join(filepath.Dir(store.Path()), "absent.socket")
	return local
}

func testScope() GrantScope {
	return GrantScope{
		AnalyzerVersion: "classifier-v1",
		ActionKind:      "service_control",
		Host:            "test-host",
		Principal:       "test-operator",
		Cwd:             "/var/test",
		EffectDigest:    "test-effect-digest",
		Payload:         []byte("exact test payload"),
	}
}

func mint(t *testing.T, a Authority, scope GrantScope, ttl time.Duration) Grant {
	t.Helper()
	grant, err := a.MintGrant(context.Background(), scope, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func assertConsumed(t *testing.T, a Authority, scope GrantScope, want bool) {
	t.Helper()
	if got, err := a.ConsumeGrant(context.Background(), scope); err != nil || got != want {
		t.Fatalf("ConsumeGrant = %v, %v, want %v, nil", got, err, want)
	}
}

func TestConsumeRejectsSQLiteTampering(t *testing.T) {
	tests := []struct {
		name   string
		spend  bool
		tamper func(t *testing.T, a Authority, store *state.Store, g Grant)
	}{
		{"forged row", false, func(t *testing.T, _ Authority, s *state.Store, g Grant) {
			db, err := sql.Open("sqlite", s.Path())
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(`
				INSERT INTO authority_grants (id, scope_digest, issued_at, expires_at, consumed, mac)
				SELECT ?, scope_digest, issued_at, expires_at, consumed, ? FROM authority_grants WHERE id = ?`,
				strings.Repeat("a", 32), strings.Repeat("b", 64), g.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("DELETE FROM authority_grants WHERE id = ?", g.ID); err != nil {
				t.Fatal(err)
			}
		}},
		{"id", false, func(t *testing.T, _ Authority, s *state.Store, g Grant) {
			tamperGrant(t, s, "id = ?", g.ID, strings.Repeat("a", 32))
		}},
		{"scope digest", false, func(t *testing.T, _ Authority, s *state.Store, g Grant) {
			tamperGrant(t, s, "scope_digest = ?", g.ID, strings.Repeat("a", 64))
		}},
		{"issued at", false, func(t *testing.T, _ Authority, s *state.Store, g Grant) {
			tamperGrant(t, s, "issued_at = ?", g.ID, g.IssuedAt.Add(-time.Second).UnixNano())
		}},
		{"expiry", false, func(t *testing.T, _ Authority, s *state.Store, g Grant) {
			tamperGrant(t, s, "expires_at = ?", g.ID, g.ExpiresAt.Add(-time.Second).UnixNano())
		}},
		{"reset consumed", true, func(t *testing.T, _ Authority, s *state.Store, g Grant) {
			tamperGrant(t, s, "consumed = 0", g.ID)
		}},
		{"mac", false, func(t *testing.T, _ Authority, s *state.Store, g Grant) {
			tamperGrant(t, s, "mac = ?", g.ID, strings.Repeat("a", 64))
		}},
		{"mac copied from same scope", false, func(t *testing.T, a Authority, s *state.Store, g Grant) {
			other := mint(t, a, testScope(), MaxGrantTTL)
			tamperGrant(t, s, "mac = ?", g.ID, grantMACOnDisk(t, s, other.ID))
			if _, err := s.Exec(context.Background(), "DELETE FROM authority_grants WHERE id = ?", other.ID); err != nil {
				t.Fatal(err)
			}
		}},
		{"scope copied onto different payload", false, func(t *testing.T, a Authority, s *state.Store, g Grant) {
			otherScope := testScope()
			otherScope.Payload = []byte("different payload")
			other := mint(t, a, otherScope, MaxGrantTTL)
			var digest string
			if err := s.QueryRow(context.Background(), "SELECT scope_digest FROM authority_grants WHERE id = ?", g.ID).Scan(&digest); err != nil {
				t.Fatal(err)
			}
			tamperGrant(t, s, "scope_digest = ?, mac = ?", g.ID, strings.Repeat("c", 64), strings.Repeat("d", 64))
			tamperGrant(t, s, "scope_digest = ?", other.ID, digest)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := testStore(t)
			a := testAuthority(t, store, Options{})
			scope := testScope()
			g := mint(t, a, scope, MaxGrantTTL)
			if tt.spend {
				assertConsumed(t, a, scope, true)
			}
			tt.tamper(t, a, store, g)
			assertConsumed(t, a, scope, false)
		})
	}
}

func tamperGrant(t *testing.T, store *state.Store, set, id string, args ...any) {
	t.Helper()
	// Open the same SQLite database directly to simulate a writer that
	// bypasses the authority and state masking.
	db, err := sql.Open("sqlite", store.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	result, err := db.Exec("UPDATE authority_grants SET "+set+" WHERE id = ?", append(args, id)...)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("tamper affected %d rows, err %v", n, err)
	}
}

func TestGrantScopeExact(t *testing.T) {
	tests := []struct {
		name   string
		change func(*GrantScope)
	}{
		{"analyzer version", func(s *GrantScope) { s.AnalyzerVersion += "2" }},
		{"action kind", func(s *GrantScope) { s.ActionKind += "2" }},
		{"host", func(s *GrantScope) { s.Host += "2" }},
		{"principal", func(s *GrantScope) { s.Principal += "2" }},
		{"cwd", func(s *GrantScope) { s.Cwd += "2" }},
		{"effect digest", func(s *GrantScope) { s.EffectDigest += "2" }},
		{"payload", func(s *GrantScope) { s.Payload = append(s.Payload, 0) }},
		{"adjacent fields with a delimiter", func(s *GrantScope) {
			s.Host = "host"
			s.Principal = "name\x00operator"
		}},
		{"adjacent fields without a delimiter", func(s *GrantScope) {
			s.Host = "host\x00"
			s.Principal = "nameoperator"
		}},
	}
	a := testAuthority(t, testStore(t), Options{})
	scope := testScope()
	scope.Host, scope.Principal = "host\x00name", "operator"
	mint(t, a, scope, MaxGrantTTL)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changed := scope
			changed.Payload = bytes.Clone(scope.Payload)
			tt.change(&changed)
			assertConsumed(t, a, changed, false)
		})
	}
	assertConsumed(t, a, scope, true)
	assertConsumed(t, a, scope, false)
}

func TestGrantBindsLivePolicyAtMintAndConsume(t *testing.T) {
	policy := testPolicy(t, securitypolicy.ProfileReasonable)
	var current atomic.Pointer[securitypolicy.EffectivePolicy]
	current.Store(&policy)
	a := testAuthority(t, testStore(t), Options{
		PolicyLoader: func() securitypolicy.EffectivePolicy { return *current.Load() },
	})
	mint(t, a, testScope(), MaxGrantTTL)
	replacement := testPolicy(t, securitypolicy.ProfileExtraStrict)
	current.Store(&replacement)
	if a.Policy().Hash != replacement.Hash {
		t.Fatal("Policy did not return the current policy")
	}
	assertConsumed(t, a, testScope(), false)
	mint(t, a, testScope(), MaxGrantTTL)
	assertConsumed(t, a, testScope(), true)
	assertConsumed(t, a, testScope(), false)
}

func TestGrantTTL(t *testing.T) {
	tests := []struct {
		name    string
		ttl     time.Duration
		elapsed time.Duration
		mintErr bool
		consume bool
	}{
		{"zero", 0, 0, true, false},
		{"negative", -time.Second, 0, true, false},
		{"over maximum", 15*time.Minute + time.Nanosecond, 0, true, false},
		{"before expiry", 15 * time.Minute, 15*time.Minute - time.Nanosecond, false, true},
		{"at expiry", time.Second, time.Second, false, false},
		{"after expiry", time.Second, time.Second + time.Nanosecond, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := testTime
			a := testAuthority(t, testStore(t), Options{Now: func() time.Time { return now }})
			grant, err := a.MintGrant(context.Background(), testScope(), tt.ttl)
			if (err != nil) != tt.mintErr {
				t.Fatalf("MintGrant error = %v, want error %v", err, tt.mintErr)
			}
			if !tt.mintErr && (!grant.IssuedAt.Equal(now) || !grant.ExpiresAt.Equal(now.Add(tt.ttl))) {
				t.Fatalf("unexpected grant times: %v to %v", grant.IssuedAt, grant.ExpiresAt)
			}
			now = now.Add(tt.elapsed)
			assertConsumed(t, a, testScope(), tt.consume)
		})
	}
}

func TestConcurrentGrantConsumption(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	// Use another store connection and instance to exercise the SQLite
	// transaction boundary independently of Go process-local serialization.
	otherStore, err := state.Open(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer otherStore.Close()
	other := testAuthority(t, otherStore, Options{})
	mint(t, a, testScope(), MaxGrantTTL)
	start := make(chan struct{})
	var winners atomic.Int32
	var workers sync.WaitGroup
	for _, candidate := range []Authority{a, other} {
		workers.Go(func() {
			<-start
			ok, err := candidate.ConsumeGrant(context.Background(), testScope())
			if err != nil {
				t.Error(err)
			}
			if ok {
				winners.Add(1)
			}
		})
	}
	close(start)
	workers.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("winning consumers = %d, want 1", got)
	}
}

func TestGrantStateDoesNotPersistRawScope(t *testing.T) {
	store := testStore(t)
	a := testAuthority(t, store, Options{})
	scope := testScope()
	mint(t, a, scope, MaxGrantTTL)
	for _, path := range []string{store.Path(), store.Path() + "-wal"} {
		data, err := os.ReadFile(path)
		if path != store.Path() && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{string(scope.Payload), scope.Principal, scope.Cwd, scope.EffectDigest} {
			if bytes.Contains(data, []byte(raw)) {
				t.Errorf("found raw grant scope field in %s", path)
			}
		}
	}
}
