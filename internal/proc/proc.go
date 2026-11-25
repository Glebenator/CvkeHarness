// Package proc hardens and runs child processes: whole-group kill on
// cancel/timeout, bounded output capture, os.Pipe pipelines with zero sh -c,
// an allowlisted child environment, a trusted-PATH resolver and the Tier B
// sudo -n rule.
//
// Plan section 2.1 ("Process & Env Hygiene") and the Tier B row of 2.2.
//
// Unix: SysProcAttr.Setsid only. Setsid combined with Setpgid fails with
// EPERM (the child becomes a group leader through setpgid and setsid then
// refuses), so Harden forces Setpgid off. Cancel sends SIGKILL to -pid,
// which reaches every descendant that stayed in the child's session group.
//
// Windows: CREATE_NEW_PROCESS_GROUP plus a Job Object with
// KILL_ON_JOB_CLOSE, assigned right after Start. A descendant spawned in the
// few instructions between CreateProcess and AssignProcessToJobObject can
// escape the job; Go does not expose the primary thread handle needed for
// the CREATE_SUSPENDED fix, and v2.0 only stubs Windows sandboxing.
//
// Contract with internal/sandbox: Runner.Prepare returns an unstarted
// *exec.Cmd built with exec.CommandContext; callers pass it to Harden (or
// Run, which hardens for them). No function here touches os.Stdin/os.Stdout.
package proc

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Tier mirrors sandbox.Tier ("A" confined read, "B" approved mutation)
// without importing it, so the sandbox package may depend on proc.
type Tier string

const (
	TierA Tier = "A"
	TierB Tier = "B"
)

// WaitDelay bounds how long Wait keeps waiting for I/O after the child
// exits or is killed (a descendant holding the pipe open).
const WaitDelay = 2 * time.Second

// Default output caps used by Run when Options leaves them zero.
const (
	DefaultStdoutCap = 1 << 20
	DefaultStderrCap = 256 << 10
)

// Process is a hardened command. Create it with Harden.
type Process struct {
	Cmd *exec.Cmd

	mu     sync.Mutex
	waited bool
	plat   platform
}

// Harden applies process-group hygiene to an unstarted cmd, which must have
// been created with exec.CommandContext (exec rejects a Cancel otherwise).
// It sets the platform group attributes, a Cancel that kills the whole
// group and WaitDelay (if unset). A nil Stdin stays nil, which exec wires
// to the null device. Harden is not idempotent; call it once per cmd.
func Harden(cmd *exec.Cmd) *Process {
	p := &Process{Cmd: cmd}
	hardenAttr(cmd)
	cmd.Cancel = p.Kill
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = WaitDelay
	}
	return p
}

// Start starts the command and attaches platform group tracking. If
// tracking fails the child is killed and an error returned (fail closed).
func (p *Process) Start() error {
	if err := p.Cmd.Start(); err != nil {
		return err
	}
	p.mu.Lock()
	err := p.plat.attach(p.Cmd.Process)
	if err != nil {
		_ = p.Cmd.Process.Kill()
		p.waited = true // turns a concurrent Cancel into a no-op
	}
	p.mu.Unlock()
	if err != nil {
		_ = p.Cmd.Wait() // not under mu: Wait joins the Cancel goroutine
		p.plat.release()
		return err
	}
	return nil
}

// Wait waits for the command, then kills whatever is left of its group so
// no descendant outlives the invocation. A descendant still holding the
// child's output pipe delays Wait by WaitDelay, which then returns
// exec.ErrWaitDelay (the output may be incomplete).
func (p *Process) Wait() error {
	err := p.Cmd.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.waited {
		p.plat.kill(p.Cmd.Process)
		p.plat.release()
		p.waited = true
	}
	return err
}

// Kill kills the whole process group. It is safe to call concurrently and
// is a no-op before Start or after Wait.
func (p *Process) Kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.waited || p.Cmd.Process == nil {
		return nil
	}
	p.plat.kill(p.Cmd.Process)
	return nil
}

// Options configures Run.
type Options struct {
	// Stdin feeds the first stage; nil means the null device.
	Stdin io.Reader
	// Timeout kills every stage when it elapses; zero means only ctx.
	Timeout time.Duration
	// StdoutCap and StderrCap bound captured bytes; zero means default.
	StdoutCap, StderrCap int
}

// Stage is the outcome of one pipeline stage.
type Stage struct {
	// ExitCode is the exit status, or -1 if killed by a signal or never run.
	ExitCode int
	// Err is set for failures other than a plain non-zero exit (I/O wait
	// timeout, sudo password required, ...).
	Err error
}

// Result is the outcome of Run.
type Result struct {
	Stdout, Stderr                   []byte
	StdoutTruncated, StderrTruncated bool
	// StdoutTotal and StderrTotal count all bytes written, kept or not.
	StdoutTotal, StderrTotal int64
	Stages                   []Stage
	TimedOut                 bool
	Canceled                 bool
}

// ExitCode returns the last stage's exit code (shell pipeline semantics).
func (r *Result) ExitCode() int { return r.Stages[len(r.Stages)-1].ExitCode }

// Run hardens and runs cmds as a linear pipeline cmds[0] | cmds[1] | ...
// joined with os.Pipe. Each stage leads its own session (POSIX setpgid
// cannot join a group in another session, and the harness is not in the
// child's), so the pipeline is killed as a unit by signalling every stage's
// group on timeout or ctx cancel. The last stage's stdout and every stage's
// stderr are captured with caps. Run owns stdio wiring: cmds must have nil
// Stdin, Stdout and Stderr. A non-zero exit is reported in Stages, not as
// an error; the error is for invalid input or start failure.
func Run(ctx context.Context, opts Options, cmds ...*exec.Cmd) (*Result, error) {
	if len(cmds) == 0 {
		return nil, errors.New("proc: no commands")
	}
	for _, c := range cmds {
		if c.Stdin != nil || c.Stdout != nil || c.Stderr != nil {
			return nil, errors.New("proc: Run owns stdio; leave Stdin/Stdout/Stderr nil")
		}
	}
	stdout := NewCappedBuffer(orDefault(opts.StdoutCap, DefaultStdoutCap))
	stderr := NewCappedBuffer(orDefault(opts.StderrCap, DefaultStderrCap))

	var parentEnds []*os.File
	closeEnds := func() {
		for _, f := range parentEnds {
			_ = f.Close()
		}
		parentEnds = nil
	}
	cmds[0].Stdin = opts.Stdin
	for i := 0; i < len(cmds)-1; i++ {
		r, w, err := os.Pipe()
		if err != nil {
			closeEnds()
			return nil, err
		}
		parentEnds = append(parentEnds, r, w)
		cmds[i].Stdout = w
		cmds[i+1].Stdin = r
	}
	cmds[len(cmds)-1].Stdout = stdout
	procs := make([]*Process, len(cmds))
	for i, c := range cmds {
		c.Stderr = stderr
		procs[i] = Harden(c)
	}

	killAll := func() {
		for _, p := range procs {
			_ = p.Kill()
		}
	}
	for i, p := range procs {
		if err := p.Start(); err != nil {
			closeEnds()
			killAll()
			for _, q := range procs[:i] {
				_ = q.Wait()
			}
			return nil, err
		}
	}
	// Children hold their own copies; dropping ours lets EOF and SIGPIPE
	// propagate between stages.
	closeEnds()

	var timedOut atomic.Bool
	stopCtx := context.AfterFunc(ctx, killAll)
	defer stopCtx()
	if opts.Timeout > 0 {
		t := time.AfterFunc(opts.Timeout, func() {
			timedOut.Store(true)
			killAll()
		})
		defer t.Stop()
	}

	res := &Result{Stages: make([]Stage, len(cmds))}
	for i, p := range procs {
		err := p.Wait()
		st := Stage{ExitCode: -1}
		if ps := p.Cmd.ProcessState; ps != nil {
			st.ExitCode = ps.ExitCode()
		}
		var ee *exec.ExitError
		if err != nil && !errors.As(err, &ee) {
			st.Err = err
		}
		res.Stages[i] = st
	}
	res.TimedOut = timedOut.Load()
	res.Canceled = !res.TimedOut && ctx.Err() != nil
	res.Stdout, res.StdoutTruncated, res.StdoutTotal = stdout.Bytes(), stdout.Truncated(), stdout.Total()
	res.Stderr, res.StderrTruncated, res.StderrTotal = stderr.Bytes(), stderr.Truncated(), stderr.Total()
	for i, c := range cmds {
		st := &res.Stages[i]
		if st.Err == nil && st.ExitCode != 0 && isSudo(c.Path) {
			st.Err = SudoFailure(res.Stderr)
		}
	}
	return res, nil
}

func isSudo(path string) bool {
	b := filepath.Base(path)
	return b == "sudo" || b == "sudo.exe"
}

func orDefault(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}

// CappedBuffer is an io.Writer that keeps the first max bytes and discards
// the rest while still reporting success, so a child never blocks on a full
// pipe. It is safe for concurrent writers.
type CappedBuffer struct {
	mu    sync.Mutex
	buf   []byte
	max   int
	total int64
}

// NewCappedBuffer returns a buffer keeping at most max bytes.
func NewCappedBuffer(max int) *CappedBuffer { return &CappedBuffer{max: max} }

// Write implements io.Writer and never fails.
func (b *CappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += int64(len(p))
	if room := b.max - len(b.buf); room > 0 {
		b.buf = append(b.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// Bytes returns a copy of the kept bytes.
func (b *CappedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf...)
}

// Truncated reports whether bytes were discarded.
func (b *CappedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total > int64(len(b.buf))
}

// Total returns the number of bytes written, kept or not.
func (b *CappedBuffer) Total() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}
