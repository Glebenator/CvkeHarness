package sandbox

import "context"

// S1-12 replaces this stub with Seatbelt confinement.
type platformRunner struct{}

func (platformRunner) Status() Status {
	return Status{Mechanism: "none", Reason: "tier A sandbox not implemented on darwin"}
}

func (platformRunner) Prepare(ctx context.Context, spec Spec) (*Prepared, error) {
	return prepareStub(ctx, spec)
}
