//go:build !linux && !darwin && !windows

package sandbox

import "context"

type platformRunner struct{}

func (platformRunner) Status() Status {
	return Status{Mechanism: "none", Reason: "tier A sandbox not supported on this platform"}
}

func (platformRunner) Prepare(ctx context.Context, spec Spec) (*Prepared, error) {
	return prepareStub(ctx, spec)
}
