package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
)

// Tier is the confinement class of a command.
type Tier string

const (
	// TierA is confined read: no writes outside a private per-invocation
	// TMPDIR, no credential or socket access, sanitized env.
	TierA Tier = "A"
	// TierB is human-approved mutation: unconfined (so sudo -n, systemctl,
	// apt and docker work) but hardened by the caller's process hygiene.
	TierB Tier = "B"
)

// ErrUnavailable is returned when Tier A confinement is requested but the
// platform mechanism is missing or failed its probe.
var ErrUnavailable = errors.New("sandbox: tier A confinement unavailable")

// Spec describes one command to run. Argv[0] must already be an absolute
// path resolved against the trusted PATH (never cwd).
type Spec struct {
	Tier Tier
	Argv []string
	// Dir is the working directory.
	Dir string
	// Env is the already-sanitized child environment (KEY=VALUE).
	Env []string
	// ReadRoots are extra read grants for Tier A beyond the platform
	// baseline; protected paths under them stay denied.
	ReadRoots []string
	// Local marks a Tier A command that needs no sockets (ls, cat, grep,
	// df, ...). Linux then denies socket creation using seccomp, including
	// network families Landlock does not mediate. Unnamed, connected Unix
	// stream and seqpacket pairs are still allowed. Prepare fails closed
	// when the filter cannot be installed. Ignored for Tier B.
	Local bool
	// Loopback lets a Local command connect to this machine only
	// (operator-pinned health probes): loopback addresses, and on macOS the
	// host's own interface addresses, which Seatbelt's "localhost" also
	// matches. No other host is reachable. Prepare refuses it where
	// LoopbackSupported is false.
	Loopback bool
}

// LoopbackSupported reports whether Tier A can confine a command to
// loopback connections. Seatbelt matches remote addresses; Landlock filters
// TCP by port only and seccomp cannot read connect()'s address, so Linux
// cannot express it.
const LoopbackSupported = runtime.GOOS == "darwin"

// ErrLoopbackUnsupported is returned for a Loopback spec where
// LoopbackSupported is false.
var ErrLoopbackUnsupported = errors.New("sandbox: this platform cannot limit a command to loopback connections")

// Prepared is a ready-to-start confined command.
type Prepared struct {
	// Cmd is not started. Callers may set Stdin/Stdout/Stderr, SysProcAttr,
	// Cancel and WaitDelay, but must not change Path, Args or ExtraFiles.
	Cmd *exec.Cmd
	// TempDir is the private writable TMPDIR for Tier A ("" for Tier B).
	TempDir string
	// Cleanup releases TempDir and helper resources; call it after Wait.
	Cleanup func()
}

// Status reports what confinement the platform provides.
type Status struct {
	// Available is true when Tier A confinement can be enforced.
	Available bool
	// Mechanism is "landlock", "seatbelt" or "none".
	Mechanism string
	// Version is the probed mechanism version (for example the Landlock ABI).
	Version string
	// Reason explains why the sandbox is unavailable, when it is.
	Reason string
	// Warnings lists degradations that do not disable the sandbox (for
	// example docker group membership leaving pathname sockets reachable).
	Warnings []string
}

// Runner prepares commands under the platform's confinement.
type Runner interface {
	// Status reports sandbox availability; it must be cheap and cached.
	Status() Status
	// Prepare builds the command for spec. Tier A returns ErrUnavailable
	// when Status().Available is false; it never silently runs unconfined.
	Prepare(ctx context.Context, spec Spec) (*Prepared, error)
}

// Default returns the Runner for the current platform.
func Default() Runner { return platformRunner{} }

// prepareUnconfined builds a Tier B command. Process hygiene is applied by
// the caller (S1-10).
func prepareUnconfined(ctx context.Context, spec Spec) (*Prepared, error) {
	if err := validateArgv(spec.Argv); err != nil {
		return nil, err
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

// prepareStub is shared by platform stubs that have no Tier A mechanism yet.
func prepareStub(ctx context.Context, spec Spec) (*Prepared, error) {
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
