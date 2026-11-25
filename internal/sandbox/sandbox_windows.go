//go:build windows

package sandbox

import "context"

// Windows stays unconfined in v2.0 (plan 2.2): Tier A is refused and the UI
// displays the UNCONFINED badge; Tier B runs unconfined via internal/proc.
type platformRunner struct{}

func (platformRunner) Status() Status {
	return Status{
		Available: false,
		Mechanism: "none",
		Reason:    "Tier A OS sandbox is not supported on Windows; commands will run UNCONFINED",
	}
}

func (platformRunner) Prepare(ctx context.Context, spec Spec) (*Prepared, error) {
	return prepareStub(ctx, spec)
}
