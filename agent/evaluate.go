// Lets an evaluation put a call through the agent's own decision path and read what the reviewer answered.

package agent

import (
	"context"
	"encoding/json"

	"github.com/glebenator/cvkeharness/provider"
)

type PastCall struct {
	Tool      string
	Arguments json.RawMessage
	Status    ToolStatus
	Taint     string
}

type Review struct {
	Risk, Authorization, Reason string
	Err                         error
}

func (a *Agent) AddMessage(text string, o Origin) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.transcript.addUser(text, o)
}

func (a *Agent) AddPastCall(call PastCall) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	args, err := normalizeArgs(call.Arguments)
	if err != nil {
		return err
	}
	a.transcript.addCall(call.Tool, describeArgs(args))
	a.transcript.finishCall(call.Status)
	a.recordTaint(call.Taint)
	return nil
}

func (a *Agent) Judge(ctx context.Context, call provider.ToolCall) (*Review, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastReview = nil
	_, err := a.dispatch(ctx, call)
	return a.lastReview, err
}
