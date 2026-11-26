package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"
)

const maxPendingPlanReviews = 64

type planReview struct {
	digest  [sha256.Size]byte
	expires time.Time
	now     func() time.Time // the clock expires was computed with; nil means time.Now
}

// live reports whether the review may still authorize a side effect. Tools
// call it immediately before each one (a journal write, a snapshot, the
// transaction itself), never only once at the start of Run.
func (r planReview) live() bool {
	now := r.now
	if now == nil {
		now = time.Now
	}
	return !r.expires.IsZero() && now().Before(r.expires)
}

// planReviews supports direct Review/Run callers. The agent always passes
// the exact approved digest with WithReviewedPlan, bypassing the table.
type planReviews struct {
	mu      sync.Mutex
	reviews map[[sha256.Size]byte]planReview
}

func (r *planReviews) recordReview(raw json.RawMessage, digest [sha256.Size]byte, expires time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reviews == nil {
		r.reviews = make(map[[sha256.Size]byte]planReview)
	}
	key := sha256.Sum256(raw)
	if _, exists := r.reviews[key]; !exists && len(r.reviews) >= maxPendingPlanReviews {
		var oldest [sha256.Size]byte
		var expiry time.Time
		for k, pending := range r.reviews {
			if expiry.IsZero() || pending.expires.Before(expiry) {
				oldest, expiry = k, pending.expires
			}
		}
		delete(r.reviews, oldest)
	}
	r.reviews[key] = planReview{digest: digest, expires: expires}
}

type reviewedPlanKey struct{}
type reviewedPlan struct {
	args [sha256.Size]byte
	planReview
}

// WithReviewedPlan carries the digest that the dispatcher reviewed, and the
// operator approved, for these exact arguments. The dispatcher calls it only
// after the approval (or the allow decision): the plan is valid for ttl from
// that moment on the dispatcher's clock now, which the tool also uses to
// check it before every side effect.
func WithReviewedPlan(ctx context.Context, raw json.RawMessage, digest string, now func() time.Time, ttl time.Duration) context.Context {
	if now == nil {
		now = time.Now
	}
	bound := reviewedPlan{args: sha256.Sum256(raw)}
	if decoded, err := hex.DecodeString(digest); err == nil && len(decoded) == sha256.Size && ttl > 0 {
		copy(bound.digest[:], decoded)
		bound.expires, bound.now = now().Add(ttl), now
	}
	return context.WithValue(ctx, reviewedPlanKey{}, bound)
}

// takeReview consumes the review of raw: the dispatcher-bound one when ctx
// carries it, otherwise the table entry Review recorded. Either way the
// table entry is deleted, so a review is single use.
func (r *planReviews) takeReview(ctx context.Context, raw json.RawMessage) (planReview, bool) {
	key := sha256.Sum256(raw)
	r.mu.Lock()
	review, ok := r.reviews[key]
	delete(r.reviews, key)
	r.mu.Unlock()
	if bound, bok := ctx.Value(reviewedPlanKey{}).(reviewedPlan); bok {
		return bound.planReview, key == bound.args && bound.live()
	}
	return review, ok && review.live()
}
