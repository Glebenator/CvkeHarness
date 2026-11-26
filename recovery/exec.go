package recovery

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
)

// fixedCommand is one operator-pinned executable run with a fixed argv: the
// NGINX and sshd syntax checks, the fleet SSH transport and the macOS
// identity probe. Every run goes through internal/proc: own session, whole
// group killed on timeout/cancel, WaitDelay, capped capture and an
// allowlisted environment (no inherited variables, private TMPDIR). The
// binary is always an absolute path the engine has fingerprinted or fixed;
// nothing is resolved through PATH and nothing goes through a shell.
type fixedCommand struct {
	tier    proc.Tier
	timeout time.Duration
	dir     string
	// extraEnv is appended after proc.Env's allowlist.
	extraEnv []string
	// stdoutCap > 0 captures stdout (failing when exceeded); 0 discards it.
	stdoutCap int
}

var errOutputLimit = errors.New("command output limit exceeded")

// run executes binary args and returns the captured stdout. stderr is never
// captured beyond one byte: diagnostics of these tools can include raw
// configuration or remote banners and are never returned or persisted.
func (c fixedCommand) run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(binary) || filepath.Clean(binary) != binary {
		return nil, fmt.Errorf("recovery executable must be a clean absolute path")
	}
	env, err := proc.Env(c.tier, proc.EnvOptions{})
	if err != nil {
		return nil, err
	}
	defer env.Cleanup()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(env.Vars, c.extraEnv...)
	cmd.Dir = c.dir
	cmd.WaitDelay = time.Second
	stdoutCap := c.stdoutCap
	if stdoutCap <= 0 {
		stdoutCap = 1
	}
	res, err := proc.Run(ctx, proc.Options{Tier: c.tier, Timeout: c.timeout, StdoutCap: stdoutCap, StderrCap: 1}, cmd)
	if err != nil {
		return nil, err
	}
	if err := res.Stages[0].Err; err != nil {
		return nil, err
	}
	if res.TimedOut || res.Canceled {
		return nil, fmt.Errorf("command timed out or was cancelled: %w", context.DeadlineExceeded)
	}
	if code := res.ExitCode(); code != 0 {
		if s := res.Stages[0].Signal; s != "" {
			return nil, fmt.Errorf("command terminated by signal %s", s)
		}
		return nil, fmt.Errorf("command exited with status %d", code)
	}
	if c.stdoutCap <= 0 {
		return nil, nil
	}
	if res.StdoutTruncated {
		return nil, errOutputLimit
	}
	return res.Stdout, nil
}
