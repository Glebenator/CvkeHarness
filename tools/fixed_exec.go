// Runs fixed-argv subprocesses with scrubbed environments, custom PATH, stdin, and output caps.

package tools

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
)

type fixedRun struct {
	env                  proc.EnvOptions
	path                 []string
	vars                 [][2]string
	stdin                []byte
	timeout              time.Duration
	stdoutCap, stderrCap int
}

func (o fixedRun) run(ctx context.Context, argv ...string) (*proc.Result, error) {
	env, err := proc.Env(proc.TierB, o.env)
	if err != nil {
		return nil, err
	}
	defer env.Cleanup()
	vars := env.Vars
	if len(o.path) > 0 {
		vars = setEnv(vars, "PATH", strings.Join(o.path, string(os.PathListSeparator)))
	}
	for _, kv := range o.vars {
		vars = setEnv(vars, kv[0], kv[1])
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env, cmd.Dir = vars, string(filepath.Separator)
	var stdin io.Reader
	if o.stdin != nil {
		stdin = bytes.NewReader(o.stdin)
	}
	return proc.Run(ctx, proc.Options{Tier: proc.TierB, Timeout: o.timeout, StdoutCap: o.stdoutCap, StderrCap: o.stderrCap, Stdin: stdin}, cmd)
}

func envPairs(kvs []string) [][2]string {
	out := make([][2]string, 0, len(kvs))
	for _, kv := range kvs {
		k, v, _ := strings.Cut(kv, "=")
		out = append(out, [2]string{k, v})
	}
	return out
}
