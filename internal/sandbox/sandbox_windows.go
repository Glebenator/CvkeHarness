//go:build windows

package sandbox

import (
	"context"
	"fmt"
	"path/filepath"
)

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
	// The Spec contract requires an absolute Argv[0]; a bare name would be
	// searched in the working directory first by CreateProcess.
	if len(spec.Argv) > 0 && spec.Argv[0] != "" && !filepath.IsAbs(spec.Argv[0]) {
		return nil, fmt.Errorf("sandbox: argv[0] %q is not an absolute path", spec.Argv[0])
	}
	return prepareStub(ctx, spec)
}
