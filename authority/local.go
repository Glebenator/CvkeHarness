// Constructs the local authority and connects it to policy and secret resolution.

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

type Options struct {
	Policy         securitypolicy.EffectivePolicy
	PolicyLoader   func() securitypolicy.EffectivePolicy
	ResolveSecret  func(ctx context.Context, ref string) (string, error)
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
