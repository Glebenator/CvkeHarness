// Defines the events observers receive during model turns, tool calls, and approval prompts.

package agent

import (
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/provider"
)

type EventKind string

const (
	EventText              EventKind = "text"
	EventToolStarted       EventKind = "tool_started"
	EventToolFinished      EventKind = "tool_finished"
	EventApprovalRequested EventKind = "approval_requested"
	EventApprovalDecided   EventKind = "approval_decided"
	EventUsage             EventKind = "usage"
	EventNotice            EventKind = "notice"
)

type ToolStatus string

const (
	ToolOK        ToolStatus = "ok"
	ToolFailed    ToolStatus = "failed"
	ToolError     ToolStatus = "error"
	ToolRefused   ToolStatus = "refused"
	ToolDenied    ToolStatus = "denied"
	ToolRejected  ToolStatus = "rejected"
	ToolDeferred  ToolStatus = "deferred"
	ToolCancelled ToolStatus = "cancelled"
	ToolSkipped   ToolStatus = "skipped"
	ToolCrashed   ToolStatus = "crashed"
	ToolBlocked   ToolStatus = "blocked"
)

type ToolEvent struct {
	CallID      string
	Name        string
	Summary     string
	Confinement string
	Decision    string
	Unapproved  string
	Review      string

	Status      ToolStatus
	Detail      string
	Bytes       int
	Lines       int
	Truncated   bool
	Taint       string
	approvalErr error
}

type ApprovalEvent struct {
	CallID   string
	Request  approval.Request
	Decision approval.Decision
}

type Event struct {
	Kind     EventKind
	Text     string
	Tool     *ToolEvent
	Approval *ApprovalEvent
	Usage    *provider.Usage
}

type Observer interface {
	OnEvent(Event)
}

type ObserverFunc func(Event)

func (f ObserverFunc) OnEvent(e Event) { f(e) }
