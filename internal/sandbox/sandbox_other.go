//go:build !linux && !darwin && !windows

// Provides unavailable-sandbox stubs for platforms other than Linux, macOS, and Windows.

package sandbox

import "context"

type platformRunner struct{}

func (platformRunner) Status() Status {
	return Status{Mechanism: "none", Reason: "tier A sandbox not supported on this platform"}
}

func (platformRunner) Prepare(ctx context.Context, spec Spec) (*Prepared, error) {
	return prepareStub(ctx, spec)
}
