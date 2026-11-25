package sandbox

import "context"

// Windows stays unconfined in v2.0 (plan 2.2): Tier A is refused and the UI shows the UNCONFINED badge.
type platformRunner struct{}

func (platformRunner) Status() Status {
	return Status{Mechanism: "none", Reason: "tier A sandbox not implemented on windows"}
}

func (platformRunner) Prepare(ctx context.Context, spec Spec) (*Prepared, error) {
	return prepareStub(ctx, spec)
}
