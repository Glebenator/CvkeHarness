package recovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
)

// fixedCommand is one operator-pinned executable run with a fixed argv: the
// NGINX and sshd syntax checks, the fleet SSH transport and the macOS
// identity probe. Every run goes through internal/proc: own session, whole
// group killed on timeout/cancel, WaitDelay, capped capture and an
// allowlisted environment (no inherited variables). The binary is always an
// absolute path the engine has fingerprinted or fixed; nothing is resolved
// through PATH and nothing goes through a shell.
//
// The child's TMPDIR is never the ambient temporary root: a host whose
// /tmp is writable but not sticky (which proc.Env rightly refuses as a
// parent) must still be able to validate and restore. Each run gets a fresh
// 0700 directory under <state dir>/recovery/tmp, created one component at a
// time relative to verified parent descriptors and removed afterwards. The
// locale is pinned to C (LANG and LC_ALL), whatever the parent has, so
// parsed output and diagnostics are stable.
type fixedCommand struct {
	tier    proc.Tier
	timeout time.Duration
	dir     string
	// private is the engine's private recovery directory (Engine.assets);
	// required.
	private string
	// extraEnv is appended after proc.Env's allowlist.
	extraEnv []string
	// stdoutCap > 0 captures stdout (failing when exceeded); 0 discards it.
	stdoutCap int
	// stdin, when non-nil, is the child's standard input (else the null
	// device).
	stdin []byte
	// answerCodes are non-zero exit statuses whose captured stdout is still
	// an answer (the fleet protocol's typed refusals) rather than a failure.
	answerCodes []int
}

// command returns a fixedCommand bound to e's private temporary directory.
func (e *Engine) command(tier proc.Tier, timeout time.Duration) fixedCommand {
	return fixedCommand{tier: tier, timeout: timeout, private: e.assets}
}

var errOutputLimit = errors.New("command output limit exceeded")

// cLocale is proc.EnvOptions.LookupEnv for recovery subprocesses: LANG and
// LC_ALL are always C; everything else proc.Env inherits comes from the
// parent as usual.
func cLocale(name string) (string, bool) {
	switch name {
	case "LANG", "LC_ALL":
		return "C", true
	}
	return os.LookupEnv(name)
}

// subprocessEnv builds the environment for one recovery child: proc.Env's
// allowlist with a fresh private TMPDIR and the C locale. cleanup removes
// the TMPDIR.
func subprocessEnv(tier proc.Tier, private string) (*proc.Environment, func(), error) {
	if private == "" || !filepath.IsAbs(private) {
		return nil, nil, fmt.Errorf("recovery subprocess requires the executor's private directory")
	}
	tmp, cleanup, err := privateRunTemp(private)
	if err != nil {
		return nil, nil, fmt.Errorf("recovery subprocess temporary directory: %w", err)
	}
	env, err := proc.Env(tier, proc.EnvOptions{TempDir: tmp, LookupEnv: cLocale})
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return env, cleanup, nil
}

// run executes binary args and returns the captured stdout. stderr is never
// captured beyond one byte: diagnostics of these tools can include raw
// configuration or remote banners and are never returned or persisted.
func (c fixedCommand) run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(binary) || filepath.Clean(binary) != binary {
		return nil, fmt.Errorf("recovery executable must be a clean absolute path")
	}
	env, cleanup, err := subprocessEnv(c.tier, c.private)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(env.Vars, c.extraEnv...)
	cmd.Dir = c.dir
	cmd.WaitDelay = time.Second
	stdoutCap := c.stdoutCap
	if stdoutCap <= 0 {
		stdoutCap = 1
	}
	opts := proc.Options{Tier: c.tier, Timeout: c.timeout, StdoutCap: stdoutCap, StderrCap: 1}
	if c.stdin != nil {
		opts.Stdin = bytes.NewReader(c.stdin)
	}
	res, err := proc.Run(ctx, opts, cmd)
	if err != nil {
		return nil, err
	}
	if err := res.Stages[0].Err; err != nil {
		return nil, err
	}
	if res.TimedOut || res.Canceled {
		return nil, fmt.Errorf("command timed out or was cancelled: %w", context.DeadlineExceeded)
	}
	if code := res.ExitCode(); code != 0 && (res.Stages[0].Signal != "" || !slices.Contains(c.answerCodes, code)) {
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
