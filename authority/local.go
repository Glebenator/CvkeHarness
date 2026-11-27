package authority

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

// Options configures an in-process Authority. Injected functions must be
// safe to call concurrently.
type Options struct {
	// Policy is the resolved policy for a process with static configuration.
	Policy securitypolicy.EffectivePolicy
	// PolicyLoader, when provided, takes precedence over Policy. It returns
	// the current config snapshot and is never called inside a state
	// transaction. Return a zero policy if the configuration is unavailable;
	// minting and consumption then fail closed.
	PolicyLoader func() securitypolicy.EffectivePolicy
	// ResolveSecret resolves operator-configured references. Its errors
	// must be safe for callers to display.
	ResolveSecret func(ctx context.Context, ref string) (string, error)
	// Now controls grant lifetimes and default audit timestamps. It defaults
	// to time.Now.
	Now            func() time.Time
	AuditJSONLOnly bool
}

type localAuthority struct {
	store         *state.Store
	stateDir      string
	journalSocket string
	key           [32]byte
	policy        func() securitypolicy.EffectivePolicy
	resolveSecret func(context.Context, string) (string, error)
	now           func() time.Time
	spent         *spentGrants
	auditFailures auditFailures
}

// New loads the key and migrates the grant tables in store. The key and
// fallback audit file live beside the database. The caller owns store and
// must keep it open for the lifetime of the Authority.
func New(ctx context.Context, store *state.Store, opts Options) (Authority, error) {
	if store == nil {
		return nil, errors.New("authority: state store is required")
	}
	policy := opts.PolicyLoader
	if policy == nil {
		if opts.Policy.Hash == "" {
			return nil, errors.New("authority: effective policy is required")
		}
		policy = func() securitypolicy.EffectivePolicy { return opts.Policy }
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	if err := store.Migrate(ctx, grantMigration); err != nil {
		return nil, err
	}
	dir := filepath.Dir(store.Path())
	key, err := loadOrCreateKey(filepath.Join(dir, keyFile))
	if err != nil {
		return nil, fmt.Errorf("authority: open grant key: %w", err)
	}
	journalSocket := "/run/systemd/journal/socket"
	if opts.AuditJSONLOnly {
		journalSocket = ""
	}
	return &localAuthority{
		store:         store,
		stateDir:      dir,
		journalSocket: journalSocket,
		key:           key,
		policy:        policy,
		resolveSecret: opts.ResolveSecret,
		now:           now,
		spent:         spentGrantsFor(store.Path()),
	}, nil
}

func (a *localAuthority) Policy() securitypolicy.EffectivePolicy {
	return a.policy()
}

func (a *localAuthority) ResolveSecret(ctx context.Context, ref string) (string, error) {
	if a.resolveSecret == nil {
		return "", errors.New("authority: secret resolver is unavailable")
	}
	value, err := a.resolveSecret(ctx, ref)
	if err != nil {
		return "", err
	}
	secrets.RegisterLiteral(value)
	return value, nil
}
