package tui

import (
	"context"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
)

// PlaceholderApprovalNotice is shown when an action requires approval before
// S3-08 delivers the interactive Effect Card approval modal.
const PlaceholderApprovalNotice = "approval needed — the approval view arrives in the next build; run this request from `cvkeharness run` for now"

// PlaceholderBroker rejects every approval request with a visible notice.
// It never auto-approves anything; S3-08 replaces it.
type PlaceholderBroker struct{ obs agent.Observer }

// NewPlaceholderBroker returns a PlaceholderBroker that notifies obs.
func NewPlaceholderBroker(obs agent.Observer) *PlaceholderBroker { return &PlaceholderBroker{obs: obs} }

// Decide implements approval.Broker.
func (b *PlaceholderBroker) Decide(ctx context.Context, req approval.Request) (approval.Decision, error) {
	tier := max(approval.EffectiveTier(req.Card), approval.Tier1)
	if ctx.Err() != nil {
		return approval.Decision{Outcome: approval.Cancelled, Tier: tier, Channel: "tui"}, approval.ErrOperatorCancelled
	}
	if b.obs != nil {
		b.obs.OnEvent(agent.Event{Kind: agent.EventNotice, Text: PlaceholderApprovalNotice})
	}
	return approval.Decision{Outcome: approval.Rejected, Tier: tier, Channel: "tui", Note: PlaceholderApprovalNotice}, nil
}
