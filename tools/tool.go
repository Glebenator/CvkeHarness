package tools

import (
	"context"
	"encoding/json"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// Tool is an action the model can request.
type Tool interface {
	// Name is the stable function name exposed to the model; it must match
	// ^[a-z][a-z0-9_]{0,63}$.
	Name() string
	// Description tells the model when and how to use the tool.
	Description() string
	// Schema is the JSON Schema (an object schema) for the arguments.
	Schema() json.RawMessage
	// Effects classifies what Run would do with these exact arguments.
	// Invalid or unclassifiable arguments must return an error (fail closed)
	// rather than an empty or optimistic effect list.
	Effects(args json.RawMessage) ([]securitypolicy.Effect, error)
	// Run executes the tool. It is only called after authorization.
	Run(ctx context.Context, args json.RawMessage) (Result, error)
}

// Reviewer is implemented by mutating tools to preview an action as a
// structured Effect Card before approval. Review must not change any state.
type Reviewer interface {
	Review(ctx context.Context, args json.RawMessage) (approval.EffectCard, error)
}

// ApprovalFloor is implemented by a tool some of whose calls must never run
// without a human approval, whatever the policy decides: the generic
// dispatcher turns an allow into an ask for them, the way it does for a
// shell command that needs approval (ShellReview.NeedsApproval). The tool's
// Run must enforce the same floor itself by refusing such a call unless
// its context is marked WithGrantRequired.
type ApprovalFloor interface {
	// RequiresApproval reports whether this call needs an approval and, if
	// so, why (shown as the approval reason).
	RequiresApproval(args json.RawMessage) (bool, string)
}

// LocalReadOnly declares a tool safe to include in the default job allowlist.
// Return true only if every action is a local read, with no state changes
// or network egress. Policy still evaluates each individual call.
type LocalReadOnly interface {
	LocalReadOnly() bool
}

// IsLocalReadOnly treats tools without an explicit declaration as opt-in.
func IsLocalReadOnly(tool Tool) bool {
	declaration, ok := tool.(LocalReadOnly)
	return ok && declaration.LocalReadOnly()
}

// Result is a tool's output.
type Result struct {
	// Output is the model-facing text. Tools bound it themselves (policy
	// limits.output_bytes); secret masking is applied centrally at the
	// persistence, prompt and UI boundaries.
	Output string `json:"output"`
	// Truncated reports that Output was cut to its byte cap.
	Truncated bool `json:"truncated,omitempty"`
	// Taint is non-empty when Output carries untrusted external content
	// (web pages, logs, remote telemetry); it is the provenance label fed to
	// the TaintTracker (S3-06), e.g. "web_fetch:example.com".
	Taint string `json:"taint,omitempty"`
	// Failed reports that the action ran but did not succeed: a command
	// exited non-zero, timed out, or a post-action check failed. The output
	// is still returned to the model; the UI must not show it as a success.
	// A tool whose non-zero result is an ordinary answer (an inactive
	// service, no search matches) leaves Failed false.
	Failed bool `json:"failed,omitempty"`
	// FailDetail is a short operator-facing reason when Failed is set, such
	// as "exit status 1" or "timed out after 30s".
	FailDetail string `json:"fail_detail,omitempty"`
}
