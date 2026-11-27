package scheduler

import (
	"context"
	"crypto/rand"

	"github.com/glebenator/cvkeharness/authority"
)

// Create inserts an unpinned job (tests of claim and schedule mechanics).
func (s *Store) Create(ctx context.Context, def Definitions) (Job, error) {
	now := s.now()
	def, next, err := normalize(def, now)
	if err != nil {
		return Job{}, err
	}
	id := rand.Text()
	_, err = s.db.Exec(ctx, `INSERT INTO scheduler_jobs(id,name,schedule,prompt,created_at,updated_at,next_run_at)
		VALUES(?,?,?,?,?,?,?)`, id, def.Name, def.Schedule, def.Prompt, now.UnixNano(), now.UnixNano(), next.UnixNano())
	if err != nil {
		return Job{}, err
	}
	return s.Get(ctx, id)
}

// CreatePinned creates the definition and authenticated pins, no probe.
func (s *Store) CreatePinned(ctx context.Context, def Definitions, names []string, auth authority.Authority) (Job, error) {
	return s.CreatePinnedProbe(ctx, def, names, nil, auth)
}
