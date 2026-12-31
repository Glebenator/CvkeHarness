// Runs fixed-argv recovery subprocesses with private temp directories, C locale, and output caps.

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

type fixedCommand struct {
	tier        proc.Tier
	timeout     time.Duration
	dir         string
	private     string
	extraEnv    []string
	stdoutCap   int
	stdin       []byte
	answerCodes []int
}

func (e *Engine) command(tier proc.Tier, timeout time.Duration) fixedCommand {
	return fixedCommand{tier: tier, timeout: timeout, private: e.assets}
}

var errOutputLimit = errors.New("command output limit exceeded")

func cLocale(name string) (string, bool) {
	switch name {
	case "LANG", "LC_ALL":
		return "C", true
	}
	return os.LookupEnv(name)
}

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
