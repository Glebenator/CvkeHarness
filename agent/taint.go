package agent

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// maxTaintSources bounds the per-session taint record; once it is nearly
// full one marker entry stands for every later source.
const maxTaintSources = 32

// TaintCall is what a TaintLock sees about one tool call.
type TaintCall struct {
	Tool    string
	Args    json.RawMessage
	Effects []sp.Effect
	// Taint is the session's taint record so far (oldest first).
	Taint []approval.TaintSource
	// Unattended is true when no operator can be prompted.
	Unattended bool
}

// TaintLock is the seam for the post-taint lock (plan 2.6, S3-06). The loop
// consults it for every tool call after the policy verdict and before
// authorization. It may only make the decision stricter: the loop enforces
// the strictest of the policy decision and the returned one, so a lock can
// escalate allow to ask or anything to deny, never relax a decision.
//
// v2.0 ships no lock (nil): tainted sessions are handled only by the Tier 2
// floor approval.MinimumTier applies to every card carrying taint. S3-06
// implements this interface (escalate mutating/network/schedule tools,
// deny unattended, demote memory writes) without changing the loop.
type TaintLock interface {
	Gate(ctx context.Context, call TaintCall, decision sp.Decision) (sp.Decision, string)
}

// taintRecord is the session's taint provenance. It has its own lock so an
// Observer may read it from inside an event callback.
type taintRecord struct {
	mu      sync.Mutex
	sources []approval.TaintSource
}

func (r *taintRecord) add(label string, now time.Time) {
	label = termui.SanitizeLine(secrets.Mask(label))
	if label == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sources {
		if s.Label == label {
			return
		}
	}
	switch {
	case len(r.sources) < maxTaintSources-1:
		r.sources = append(r.sources, approval.TaintSource{Label: label, At: now})
	case len(r.sources) == maxTaintSources-1:
		r.sources = append(r.sources, approval.TaintSource{Label: "(further untrusted sources)", At: now})
	}
}

func (r *taintRecord) snapshot() []approval.TaintSource {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.sources) == 0 {
		return nil
	}
	return append([]approval.TaintSource(nil), r.sources...)
}

// stricter returns the stricter of two decisions; an unknown decision
// counts as deny.
func stricter(a, b sp.Decision) sp.Decision {
	rank := func(d sp.Decision) int {
		switch d {
		case sp.DecisionAllow:
			return 0
		case sp.DecisionAsk:
			return 1
		default:
			return 2
		}
	}
	if rank(b) > rank(a) {
		if !b.Valid() {
			return sp.DecisionDeny
		}
		return b
	}
	if !a.Valid() {
		return sp.DecisionDeny
	}
	return a
}
