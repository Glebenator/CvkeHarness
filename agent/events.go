package agent

import (
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/provider"
)

// EventKind identifies an Event.
type EventKind string

const (
	// EventText carries assistant text in Event.Text.
	EventText EventKind = "text"
	// EventToolStarted announces a tool call in Event.Tool, after it was
	// classified and before it is authorized.
	EventToolStarted EventKind = "tool_started"
	// EventToolFinished reports how a tool call ended in Event.Tool.
	EventToolFinished EventKind = "tool_finished"
	// EventApprovalRequested carries the request sent to the broker in
	// Event.Approval.Request.
	EventApprovalRequested EventKind = "approval_requested"
	// EventApprovalDecided carries the broker's answer in
	// Event.Approval.Decision.
	EventApprovalDecided EventKind = "approval_decided"
	// EventUsage reports token usage of one model response in Event.Usage.
	EventUsage EventKind = "usage"
	// EventNotice carries a harness notice (context trimmed, advisor
	// failure, ...) in Event.Text.
	EventNotice EventKind = "notice"
)

// ToolStatus is how a tool call ended.
type ToolStatus string

const (
	ToolOK        ToolStatus = "ok"
	ToolError     ToolStatus = "error"     // the tool ran and failed, or its arguments were invalid
	ToolRefused   ToolStatus = "refused"   // a final refusal no approval can lift (Precheck)
	ToolDenied    ToolStatus = "denied"    // the policy denied it
	ToolRejected  ToolStatus = "rejected"  // the operator (or a non-interactive broker) declined
	ToolDeferred  ToolStatus = "deferred"  // queued for operator approval
	ToolCancelled ToolStatus = "cancelled" // the turn was cancelled
)

// ToolEvent describes one tool call. Every string field is masked and
// terminal-sanitized to a single line by the loop.
type ToolEvent struct {
	CallID string
	Name   string
	// Summary is a short rendering of the arguments (the command line for
	// the shell tool).
	Summary string
	// Confinement is "confined" or "unconfined" for the shell tool, ""
	// when the loop does not know.
	Confinement string
	// Decision is the policy decision (allow, ask, deny), empty when the
	// call never reached the policy.
	Decision string

	// The fields below are set on EventToolFinished only.
	Status ToolStatus
	// Detail explains a non-OK status.
	Detail    string
	Bytes     int
	Lines     int
	Truncated bool
	Taint     string
}

// ApprovalEvent is an approval request and, once decided, its decision.
// Request.Card and Request.Advice are untrusted display data: render them
// with approval.FormatCard or sanitize them.
type ApprovalEvent struct {
	CallID   string
	Request  approval.Request
	Decision approval.Decision
}

// Event is one update from the loop. Text is masked and terminal-sanitized
// (it may contain newlines); it is still untrusted model output.
type Event struct {
	Kind     EventKind
	Text     string
	Tool     *ToolEvent
	Approval *ApprovalEvent
	Usage    *provider.Usage
}

// Observer receives the loop's events synchronously, in order, from the
// goroutine running Agent.Run. It must not block for long; the loop never
// prints anything itself.
type Observer interface {
	OnEvent(Event)
}

// ObserverFunc adapts a function to Observer.
type ObserverFunc func(Event)

// OnEvent implements Observer.
func (f ObserverFunc) OnEvent(e Event) { f(e) }
