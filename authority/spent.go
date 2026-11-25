package authority

import (
	"path/filepath"
	"sync"
)

// spentGrants remembers grant IDs this process consumed until they expire.
// Anything stored in state.db, including the consumed flag and its MAC, can
// be rolled back by restoring an older copy of the file, so an authentic
// unspent row reappearing after consumption must also be checked against
// memory. Sets are shared per database path so that a reopened Store or a
// second Authority in the same process cannot bypass them.
type spentGrants struct {
	mu sync.Mutex
	// expires maps grant ID to its expiry in Unix nanoseconds.
	expires map[string]int64
}

var spentRegistry = struct {
	mu   sync.Mutex
	sets map[string]*spentGrants
}{sets: make(map[string]*spentGrants)}

// spentGrantsFor returns the process-wide spent set for the database at
// path, which is absolute (state.Store.Path).
func spentGrantsFor(path string) *spentGrants {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	spentRegistry.mu.Lock()
	defer spentRegistry.mu.Unlock()
	set := spentRegistry.sets[path]
	if set == nil {
		set = &spentGrants{expires: make(map[string]int64)}
		spentRegistry.sets[path] = set
	}
	return set
}

// add records a committed consumption and drops entries already expired at
// now, which lookup can no longer return.
func (s *spentGrants) add(id string, expiresAt, now int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for spent, expiry := range s.expires {
		if expiry <= now {
			delete(s.expires, spent)
		}
	}
	s.expires[id] = expiresAt
}

func (s *spentGrants) contains(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.expires[id]
	return ok
}

func (s *spentGrants) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.expires)
}
