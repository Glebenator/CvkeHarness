package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
)

var domainPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Step is one schema migration step, run inside the domain's transaction.
type Step func(ctx context.Context, tx *Tx) error

// SQL returns a Step that executes each statement in order.
func SQL(statements ...string) Step {
	return func(ctx context.Context, tx *Tx) error {
		for _, stmt := range statements {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return err
			}
		}
		return nil
	}
}

// Migration is the append-only schema history of one domain (for example
// "authority", "scheduler", "memory"). The domain's version is the number of
// Steps applied so far.
type Migration struct {
	Domain string
	Steps  []Step
}

// Migrate applies the steps of m not yet recorded for m.Domain, atomically.
// It is idempotent and safe to call on every start. It fails if the database
// records more steps than m declares (a newer binary migrated it).
func (s *Store) Migrate(ctx context.Context, m Migration) error {
	if !domainPattern.MatchString(m.Domain) {
		return fmt.Errorf("state: invalid migration domain %q", m.Domain)
	}
	return s.InTx(ctx, func(tx *Tx) error {
		var current int
		err := tx.QueryRow(ctx, `SELECT version FROM schema_migrations WHERE domain = ?`, m.Domain).Scan(&current)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("state: read %s schema version: %w", m.Domain, err)
		}
		if current > len(m.Steps) {
			return fmt.Errorf("state: %s schema version %d is newer than this binary (%d)", m.Domain, current, len(m.Steps))
		}
		for i := current; i < len(m.Steps); i++ {
			if m.Steps[i] == nil {
				return fmt.Errorf("state: %s migration step %d is nil", m.Domain, i+1)
			}
			if err := m.Steps[i](ctx, tx); err != nil {
				return fmt.Errorf("state: %s migration step %d: %w", m.Domain, i+1, err)
			}
		}
		if current == len(m.Steps) {
			return nil
		}
		_, err = tx.Exec(ctx, `INSERT INTO schema_migrations (domain, version) VALUES (?, ?)
			ON CONFLICT(domain) DO UPDATE SET version = excluded.version`, m.Domain, len(m.Steps))
		return err
	})
}
