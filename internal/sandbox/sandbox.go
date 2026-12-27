// Defines the sandbox Runner interface, Spec, Prepared command, Status, and stub helpers.

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
)

type Tier string

const (
	TierA Tier = "A"
	TierB Tier = "B"
)

var ErrUnavailable = errors.New("sandbox: tier A confinement unavailable")

type Spec struct {
	Tier        Tier
	Argv        []string
	Dir         string
	Env         []string
	ReadRoots   []string
	WriteRoots  []string
	GitMarkers  []string
	Local       bool
	Loopback    bool
	LocalServer bool
}

const LoopbackSupported = runtime.GOOS == "darwin"

var ErrLoopbackUnsupported = errors.New("sandbox: this platform cannot limit a command to loopback connections")

const ProjectSupported = runtime.GOOS == "darwin"

var ErrProjectUnsupported = errors.New("sandbox: this platform cannot confine a command to writing in a project folder")

type Prepared struct {
	Cmd     *exec.Cmd
	TempDir string
	Cleanup func()
}

type Status struct {
	Available bool
	Mechanism string
	Version   string
	Reason    string
	Warnings  []string
}

type Runner interface {
	Status() Status
	Prepare(ctx context.Context, spec Spec) (*Prepared, error)
}

func Default() Runner { return platformRunner{} }

func prepareUnconfined(ctx context.Context, spec Spec) (*Prepared, error) {
	if err := validateArgv(spec.Argv); err != nil {
		return nil, err
	}
	if len(spec.WriteRoots) > 0 {
		return nil, errors.New("sandbox: write roots need tier A")
	}
	cmd := exec.CommandContext(ctx, spec.Argv[0], spec.Argv[1:]...)
	cmd.Dir = spec.Dir
	cmd.Env = append([]string{}, spec.Env...)
	return &Prepared{Cmd: cmd, Cleanup: func() {}}, nil
}

func validateArgv(argv []string) error {
	if len(argv) == 0 || argv[0] == "" {
		return errors.New("sandbox: empty argv")
	}
	if !filepath.IsAbs(argv[0]) {
		return fmt.Errorf("sandbox: argv[0] %q is not an absolute path", argv[0])
	}
	return nil
}

func prepareStub(ctx context.Context, spec Spec) (*Prepared, error) {
	if len(spec.WriteRoots) > 0 {
		return nil, ErrProjectUnsupported
	}
	switch spec.Tier {
	case TierB:
		return prepareUnconfined(ctx, spec)
	case TierA:
		if err := validateArgv(spec.Argv); err != nil {
			return nil, err
		}
		return nil, ErrUnavailable
	default:
		return nil, errors.New("sandbox: unknown tier " + string(spec.Tier))
	}
}
