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
	r.reviews[key] = planReview{digest, expires}
}

type reviewedPlanKey struct{}
type reviewedPlan struct {
	args [sha256.Size]byte
	planReview
}

// WithReviewedPlan carries the digest that the dispatcher reviewed for these
// exact arguments. The dispatcher binds it into the approval grant before Run.
func WithReviewedPlan(ctx context.Context, raw json.RawMessage, digest string, expires time.Time) context.Context {
	bound := reviewedPlan{args: sha256.Sum256(raw)}
	if decoded, err := hex.DecodeString(digest); err == nil && len(decoded) == sha256.Size {
		copy(bound.digest[:], decoded)
		bound.expires = expires
	}
	return context.WithValue(ctx, reviewedPlanKey{}, bound)
}

func (r *planReviews) takeReview(ctx context.Context, raw json.RawMessage) (planReview, bool) {
	key := sha256.Sum256(raw)
	if bound, ok := ctx.Value(reviewedPlanKey{}).(reviewedPlan); ok {
		return bound.planReview, key == bound.args && time.Now().Before(bound.expires)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	review, ok := r.reviews[key]
	delete(r.reviews, key)
	return review, ok && time.Now().Before(review.expires)
}
