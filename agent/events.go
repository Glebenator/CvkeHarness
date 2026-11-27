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
	// EventToolStarted announces a tool call in Event.Tool, before it is
	// approved or run. When the call could be classified, the event comes
	// after classification and the policy decision, and Decision (and,
	// for the shell, Confinement) is set; for a call that cannot be
	// classified (unknown tool, invalid arguments, a refusal) or that the
	// loop answers itself (cancelled turn, a limit reached) they are empty.
	// Every call gets exactly one EventToolStarted followed by exactly one
	// EventToolFinished.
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
	ToolFailed    ToolStatus = "failed"    // the action ran but did not succeed (tools.Result.Failed)
	ToolError     ToolStatus = "error"     // the tool returned an error, its arguments were invalid, or authorization failed
	ToolRefused   ToolStatus = "refused"   // a final refusal no approval can lift (Precheck)
	ToolDenied    ToolStatus = "denied"    // the policy denied it
	ToolRejected  ToolStatus = "rejected"  // the operator (or a non-interactive broker) declined
	ToolDeferred  ToolStatus = "deferred"  // needs approval and no operator is present (not run, nothing queued)
	ToolCancelled ToolStatus = "cancelled" // the turn was cancelled
	ToolSkipped   ToolStatus = "skipped"   // not dispatched: a per-turn limit was reached or an earlier tool crashed
	ToolCrashed   ToolStatus = "crashed"   // the tool panicked; its outcome is unknown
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
	Decision   string
	Unapproved string

	// The fields below are set on EventToolFinished only.
	Status ToolStatus
	// Detail explains a non-OK status (for ToolFailed, the tool's
	// FailDetail such as "exit status 1").
	Detail      string
	Bytes       int
	Lines       int
	Truncated   bool
	Taint       string
	approvalErr error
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
