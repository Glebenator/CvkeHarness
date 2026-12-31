// Provides a broker that defers approval requests for later review.

package approval

import "context"

type DeferredBroker struct{}

func NewDeferredBroker() DeferredBroker { return DeferredBroker{} }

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
