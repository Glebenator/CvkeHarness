//go:build windows

// Reports Tier A sandboxing as unavailable on Windows and delegates to stub preparation.

package sandbox

import "context"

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
