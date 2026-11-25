package approval

import "context"

// DeferredBroker is a headless Broker stub for non-interactive/daemon callers.
// Tier 0 confined reads are approved immediately; Tier 1 and Tier 2 actions
// always return Outcome Deferred so work pauses until an operator approves it
// out-of-band. Persistent queue storage is wired in S3-01.
type DeferredBroker struct{}

// NewDeferredBroker returns a headless DeferredBroker.
func NewDeferredBroker() DeferredBroker { return DeferredBroker{} }

// Decide honours ctx cancellation, enforces EffectiveTier, approves Tier 0
// confined reads without prompting, and defers all Tier 1 and Tier 2 actions.
func (DeferredBroker) Decide(ctx context.Context, req Request) (Decision, error) {
	tier := EffectiveTier(req.Card)
	if err := ctx.Err(); err != nil {
		return Decision{Outcome: Rejected, Tier: tier, Channel: "queue"}, err
	}
	if tier == Tier0 {
		return Decision{Outcome: Approved, Tier: Tier0, Channel: "queue"}, nil
	}
	return Decision{
		Outcome: Deferred,
		Tier:    tier,
		Channel: "queue",
		Note:    "operator approval required",
	}, nil
}
