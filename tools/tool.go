// Defines the Tool, Reviewer, and read-only interfaces, tool Result type, and audit warning helper.

package tools

import (
	"context"
	"encoding/json"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

type Tool interface {
	Name() string
	Description() string
	Schema() json.RawMessage
	Effects(args json.RawMessage) ([]securitypolicy.Effect, error)
	Run(ctx context.Context, args json.RawMessage) (Result, error)
}

type Reviewer interface {
	Review(ctx context.Context, args json.RawMessage) (approval.EffectCard, error)
}

type ReadOnlyCall interface {
	ReadOnlyCall(args json.RawMessage) bool
}

type LocalReadOnly interface {
	LocalReadOnly() bool
}

func IsLocalReadOnly(tool Tool) bool {
	declaration, ok := tool.(LocalReadOnly)
	return ok && declaration.LocalReadOnly()
}

type Result struct {
	Output     string `json:"output"`
	Truncated  bool   `json:"truncated,omitempty"`
	Taint      string `json:"taint,omitempty"`
	Failed     bool   `json:"failed,omitempty"`
	FailDetail string `json:"fail_detail,omitempty"`
	Warning    string `json:"warning,omitempty"`
}

type outcomeAuditWarningKey struct{}

func WithOutcomeAuditWarning(ctx context.Context, report func(string)) context.Context {
	return context.WithValue(ctx, outcomeAuditWarningKey{}, report)
}

func withAuditWarning(ctx context.Context, result Result, err error) Result {
	if err == nil {
		return result
	}
	warning := "Warning: audit event not recorded: " + secrets.Mask(termui.SanitizeLine(secrets.Mask(err.Error())))
	result.Warning = clipHead(warning, 240)
	if report, ok := ctx.Value(outcomeAuditWarningKey{}).(func(string)); ok && report != nil {
		report(result.Warning)
	}
	return result
}
