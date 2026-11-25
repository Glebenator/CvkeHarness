package sandbox

import "context"

// S1-11 replaces this stub with Landlock confinement via the __sandbox-exec helper.
type platformRunner struct{}

func (platformRunner) Status() Status {
	return Status{Mechanism: "none", Reason: "tier A sandbox not implemented on linux"}
}

func (platformRunner) Prepare(ctx context.Context, spec Spec) (*Prepared, error) {
	return prepareStub(ctx, spec)
}
