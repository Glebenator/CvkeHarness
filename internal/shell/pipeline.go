package shell

import (
	"context"
	"errors"
	"os"
	"os/exec"

	"github.com/glebenator/cvkeharness/internal/proc"
)

// proc.Run owns stdio. For descriptor redirections use the same proc
// hardening with explicit OS pipe wiring, including POSIX left-to-right
// duplication semantics. Each stage still has its own tracked process group.
func runRedirected(ctx context.Context, opts proc.Options, cmds []*exec.Cmd, stages []Stage) (*proc.Result, error) {
	stdout, stderr := proc.NewCappedBuffer(opts.StdoutCap), proc.NewCappedBuffer(opts.StderrCap)
	var ends []*os.File
	closeEnds := func() {
		for _, f := range ends {
			_ = f.Close()
		}
		ends = nil
	}
	defer closeEnds()

	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	ends = append(ends, null)
	for i := 0; i < len(cmds)-1; i++ {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		ends = append(ends, r, w)
		cmds[i].Stdout, cmds[i+1].Stdin = w, r
	}
	cmds[len(cmds)-1].Stdout = stdout

	procs := make([]*proc.Process, len(cmds))
	for i, cmd := range cmds {
		cmd.Stderr = stderr
		for _, redirect := range stages[i].Redirects {
			switch redirect {
			case StdoutNull:
				cmd.Stdout = null
			case StderrToStdout:
				cmd.Stderr = cmd.Stdout
			}
		}
		procs[i] = proc.Harden(opts.Tier, cmd)
	}
	killAll := func() {
		for _, p := range procs {
			_ = p.Kill()
		}
	}
	stop := context.AfterFunc(ctx, killAll)
	defer stop()
	for i, p := range procs {
		if err := p.Start(); err != nil {
			closeEnds()
			killAll()
			for _, started := range procs[:i] {
				_ = started.Wait()
			}
			return nil, err
		}
	}
	closeEnds()
	res := &proc.Result{Stages: make([]proc.Stage, len(procs))}
	for i, p := range procs {
		err := p.Wait()
		s := proc.Stage{ExitCode: -1}
		if p.Cmd.ProcessState != nil {
			s.ExitCode = p.Cmd.ProcessState.ExitCode()
		}
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			s.Err = err
		}
		res.Stages[i] = s
	}
	res.Stdout, res.Stderr = stdout.Bytes(), stderr.Bytes()
	res.StdoutTruncated, res.StderrTruncated = stdout.Truncated(), stderr.Truncated()
	return res, nil
}
