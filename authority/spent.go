// Tracks consumed grant identifiers until their expiry.

package authority

import (
	"path/filepath"
	"sync"
)

type spentGrants struct {
	mu      sync.Mutex
	expires map[string]int64
}

var spentRegistry = struct {
	mu   sync.Mutex
	sets map[string]*spentGrants
}{sets: make(map[string]*spentGrants)}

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
