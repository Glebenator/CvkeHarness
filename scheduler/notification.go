package scheduler

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

// Notification is a closed scheduler event. Its fields can only be populated
// by the scheduler so HTTP callers cannot put arbitrary text in a payload.
type Notification struct {
	jobID  string
	status RunStatus
	reason ErrorCode
	at     time.Time
}

var generatedJobID = regexp.MustCompile(`^[A-Z2-7]{26}$`)

// TripwireNotification has no job ID because it applies to the daemon.
func TripwireNotification(at time.Time) Notification {
	return Notification{status: Failed, reason: CodePolicy, at: at}
}

func (n Notification) JobID() string { return n.jobID }

func (n Notification) MarshalJSON() ([]byte, error) {
	if n.jobID == "" {
		if n.status != Failed || n.reason != CodePolicy {
			return nil, errors.New("invalid policy notification")
		}
	} else if !generatedJobID.MatchString(n.jobID) {
		return nil, errors.New("invalid notification job ID")
	} else {
		switch n.status {
		case Failed:
			switch n.reason {
			case CodeExecution, CodePanic, CodeTimeout, CodeApproval, CodePinIntegrity, CodePromptMismatch, CodePinPolicy, CodeApprovalLimit, CodeActionReplay, CodeSandbox, CodeTokenBudget:
			default:
				return nil, errors.New("invalid failed notification reason")
			}
		case notificationBreakerOpen:
			if n.reason != CodeBreakerOpen {
				return nil, errors.New("invalid breaker notification reason")
			}
		case CompletedWithRefusals:
			if n.reason != CodeRefused && n.reason != CodeRejected {
				return nil, errors.New("invalid action refusal notification reason")
			}
		case WaitingApproval:
			if n.reason != codeApprovalRequired {
				return nil, errors.New("invalid approval notification reason")
			}
		default:
			return nil, errors.New("invalid notification status")
		}
	}
	return json.Marshal(struct {
		Schema     string    `json:"schema"`
		JobID      string    `json:"job_id"`
		Status     RunStatus `json:"status"`
		ReasonCode ErrorCode `json:"reason_code"`
		Timestamp  time.Time `json:"timestamp"`
	}{"cvkeharness.notification/1", n.jobID, n.status, n.reason, n.at.UTC()})
}

const codeApprovalRequired ErrorCode = "approval_required"

const notificationBreakerOpen RunStatus = "breaker_open"
