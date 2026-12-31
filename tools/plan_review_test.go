// Tests reviewed plan TTL handling, clock injection, and single-use table consumption.

package tools

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	base   time.Time
	offset atomic.Int64
}

func (c *fakeClock) now() time.Time          { return c.base.Add(time.Duration(c.offset.Load())) }
func (c *fakeClock) advance(d time.Duration) { c.offset.Add(int64(d)) }

func TestReviewedPlanUsesTheDispatcherClock(t *testing.T) {
	clock := &fakeClock{base: time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)}
	raw := json.RawMessage(`{"action":"upgrade"}`)
	digest := hex.EncodeToString(make([]byte, 32))
	var r planReviews

	ctx := WithReviewedPlan(context.Background(), raw, digest, clock.now, time.Minute)
	review, ok := r.takeReview(ctx, raw)
	if !ok || !review.live() {
		t.Fatal("a freshly bound review is not live on the dispatcher clock")
	}
	clock.advance(2 * time.Minute)
	if review.live() {
		t.Fatal("the review outlived its TTL on the dispatcher clock")
	}
	if _, ok := r.takeReview(ctx, raw); ok {
		t.Fatal("an expired bound review was accepted")
	}
	if _, ok := r.takeReview(WithReviewedPlan(context.Background(), raw, "not-hex", clock.now, time.Minute), raw); ok {
		t.Fatal("a malformed digest was accepted")
	}
	if _, ok := r.takeReview(WithReviewedPlan(context.Background(), raw, digest, clock.now, time.Minute), json.RawMessage(`{}`)); ok {
		t.Fatal("a review bound to other arguments was accepted")
	}
}

func TestTakeReviewDeletesTheTableEntryWhenBound(t *testing.T) {
	raw := json.RawMessage(`{"action":"upgrade"}`)
	var r planReviews
	r.recordReview(raw, [32]byte{1}, time.Now().Add(time.Hour))
	ctx := WithReviewedPlan(context.Background(), raw, strings.Repeat("01", 32), time.Now, time.Minute)
	if _, ok := r.takeReview(ctx, raw); !ok {
		t.Fatal("bound review refused")
	}
	if n := len(r.reviews); n != 0 {
		t.Fatalf("the recorded review survived a bound take: %d entries", n)
	}
	r.recordReview(raw, [32]byte{1}, time.Now().Add(time.Hour))
	if _, ok := r.takeReview(context.Background(), raw); !ok {
		t.Fatal("table review refused")
	}
	if _, ok := r.takeReview(context.Background(), raw); ok {
		t.Fatal("a table review was used twice")
	}
}
