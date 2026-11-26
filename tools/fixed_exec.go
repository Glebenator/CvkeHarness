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

// fixedRun is how the typed DevOps tools (compose_manage, package_manage,
// service_manage) run one fixed argv: under proc Tier B with its sanitized
// environment (plus the operator's passthrough), PATH set to the trusted
// path, the tool's fixed variables, cwd /, optional stdin, capped output
// and a process-group kill on timeout.
type fixedRun struct {
	env                  proc.EnvOptions
	path                 []string    // child PATH; empty keeps proc's default
	vars                 [][2]string // fixed variables, set last
	stdin                []byte
	timeout              time.Duration
	stdoutCap, stderrCap int
}

// run executes argv (argv[0] is an absolute, resolved binary). The result
// is nil only when the process could not be set up.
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

// envPairs turns KEY=value strings into fixedRun variables.
func envPairs(kvs []string) [][2]string {
	out := make([][2]string, 0, len(kvs))
	for _, kv := range kvs {
		k, v, _ := strings.Cut(kv, "=")
		out = append(out, [2]string{k, v})
	}
	return out
}
