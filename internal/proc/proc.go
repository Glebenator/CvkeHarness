// Package proc hardens and runs child processes: whole-group kill on
// cancel/timeout/exit, bounded output capture, os.Pipe pipelines with zero
// sh -c, an allowlisted child environment, a trusted-PATH resolver with a
// trust verdict, and launch-time enforcement of the Tier B sudo -n rule.
//
// Plan section 2.1 ("Process & Env Hygiene") and the Tier B row of 2.2.
//
// # Kill contract
//
// Every function here makes the same promise: when a Process is killed
// (Kill, ctx cancel, Run timeout) or its leader exits (Wait), every member
// of the child's session/process group (Unix) or Job Object (Windows) is
// sent SIGKILL / terminated. A descendant that deliberately leaves the group
// (setsid(2), setpgid(2), a double-forked daemon that does either) escapes
// this kill; so does a member running under another uid that the harness
// may not signal (the command beneath sudo, which sudo itself would relay
// signals to but cannot relay SIGKILL). proc is hygiene for cooperative
// children, not containment: Tier A (internal/sandbox) is the layer that
// addresses hostile children.
//
// # Unix
//
// SysProcAttr.Setsid only. Setsid combined with Setpgid fails with EPERM
// (the child becomes a group leader through setpgid and setsid then
// refuses), so Harden forces Setpgid off. The group id is the leader's pid.
//
// The group is killed BEFORE the leader is reaped, so the numeric pgid
// cannot have been recycled: an unreaped (zombie) leader keeps both its pid
// and its group id reserved. Linux observes the exit with
// waitid(P_PID, WEXITED|WNOWAIT); Darwin with a kqueue EVFILT_PROC
// NOTE_EXIT filter; neither reaps. Other Unixes fall back to killing the
// pgid right after Wait reaps the leader, which leaves a small window in
// which the pgid could be reused once every member has died. Signal errors
// other than ESRCH (already gone) are returned from Kill and Wait, except
// EPERM after the leader's exit has been observed: XNU reports EPERM for a
// group whose remaining members are already exiting, so the post-exit kill
// re-checks for a moment and then accepts it.
//
// Pipelines: Run starts each stage in its own session. POSIX setpgid cannot
// move a process into a group in another session, and the harness is not in
// the children's session, so "one process group" for a pipeline is not
// expressible; instead Run kills every stage's group together on timeout or
// cancel, and each stage's group as soon as its leader exits.
//
// # Windows
//
// The child is created with CREATE_NEW_PROCESS_GROUP|CREATE_SUSPENDED,
// assigned to a fresh KILL_ON_JOB_CLOSE Job Object, and only then resumed
// with NtResumeProcess, so no descendant can be created outside the job. If
// assignment or resume fails the child is terminated. This path is
// compile-verified only; it has not been run on Windows.
//
// # Contract with internal/sandbox
//
// Runner.Prepare returns an unstarted *exec.Cmd built with
// exec.CommandContext whose Env comes from Env; callers pass it to Harden
// (or Run, which hardens for them). A cmd with Env == nil is refused
// (ErrNoEnv) because Go would otherwise give the child the whole parent
// environment. No function here touches os.Stdin/os.Stdout.
package proc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Tier string

const (
	TierA Tier = "A"
	TierB Tier = "B"
)

func (t Tier) valid() bool { return t == TierA || t == TierB }

const WaitDelay = 2 * time.Second

const (
	DefaultStdoutCap = 1 << 20
	DefaultStderrCap = 256 << 10
)

var ErrNoEnv = errors.New("proc: cmd.Env must be set explicitly (use proc.Env)")

type Process struct {
	Cmd *exec.Cmd

	tier Tier

	mu          sync.Mutex
	started     bool
	proc        *os.Process
	killPending bool
	done        bool
	killErr     error
	plat        platform
}

func Harden(tier Tier, cmd *exec.Cmd) *Process {
	p := &Process{Cmd: cmd, tier: tier}
	hardenAttr(cmd)
	cmd.Cancel = p.Kill
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = WaitDelay
	}
	return p
}

func checkLaunch(tier Tier, cmd *exec.Cmd) error {
	if !tier.valid() {
		return fmt.Errorf("proc: unknown tier %q", tier)
	}
	if cmd.Env == nil {
		return ErrNoEnv
	}
	if err := checkEnvPlatform(cmd.Env); err != nil {
		return err
	}
	return checkPrivilege(tier, cmd)
}

func (p *Process) Start() error {
	if err := checkLaunch(p.tier, p.Cmd); err != nil {
		return err
	}
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return errors.New("proc: already started")
	}
	p.started = true
	p.mu.Unlock()

	if err := p.Cmd.Start(); err != nil {
		p.mu.Lock()
		p.done = true
		p.mu.Unlock()
		return err
	}
	p.mu.Lock()
	p.proc = p.Cmd.Process
	err := p.plat.attach(p.proc)
	if err != nil {
		_ = p.proc.Kill()
		p.done = true
	} else if p.killPending {
		p.killErr = errors.Join(p.killErr, p.plat.kill(p.proc))
	}
	p.mu.Unlock()
	if err != nil {
		_ = p.Cmd.Wait()
		p.plat.release()
		return err
	}
	return nil
}

func (p *Process) Wait() error {
	err, kerr := p.wait()
	if kerr != nil {
		return errors.Join(err, kerr)
	}
	return err
}

func (p *Process) wait() (err, killErr error) {
	p.mu.Lock()
	proc := p.proc
	p.mu.Unlock()
	if proc == nil {
		return p.Cmd.Wait(), nil
	}
	if p.plat.waitExit(proc) {
		p.cleanup()
	}
	err = p.Cmd.Wait()
	p.cleanup()
	return err, p.cleanupErr()
}

func (p *Process) cleanup() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done {
		return
	}
	p.killErr = errors.Join(p.killErr, p.plat.killExited(p.proc))
	p.plat.release()
	p.done = true
}

func (p *Process) Kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done {
		return nil
	}
	if p.proc == nil {
		if p.started {
			p.killPending = true
		}
		return nil
	}
	err := p.plat.kill(p.proc)
	p.killErr = errors.Join(p.killErr, err)
	return err
}

func (p *Process) cleanupErr() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.killErr
}

type Options struct {
	Tier                 Tier
	Stdin                io.Reader
	Timeout              time.Duration
	StdoutCap, StderrCap int
	Redirects            [][]Redirect
}

type Redirect uint8

const (
	StdoutToNull Redirect = iota + 1
	StderrToStdout
)

type Stage struct {
	ExitCode int
	Err      error
	Cleanup  error
	Signal   string
}

type Result struct {
	Stdout, Stderr                   []byte
	StdoutTruncated, StderrTruncated bool
	StdoutTotal, StderrTotal         int64
	Stages                           []Stage
	TimedOut                         bool
	Canceled                         bool
}

func (r *Result) ExitCode() int { return r.Stages[len(r.Stages)-1].ExitCode }

func Run(ctx context.Context, opts Options, cmds ...*exec.Cmd) (*Result, error) {
	if len(cmds) == 0 {
		return nil, errors.New("proc: no commands")
	}
	if len(opts.Redirects) > len(cmds) {
		return nil, errors.New("proc: more redirect lists than commands")
	}
	needNull := false
	for _, list := range opts.Redirects {
		for _, r := range list {
			switch r {
			case StdoutToNull:
				needNull = true
			case StderrToStdout:
			default:
				return nil, fmt.Errorf("proc: unknown redirect %d", r)
			}
		}
	}
	for _, c := range cmds {
		if c.Stdin != nil || c.Stdout != nil || c.Stderr != nil {
			return nil, errors.New("proc: Run owns stdio; leave Stdin/Stdout/Stderr nil")
		}
		if err := checkLaunch(opts.Tier, c); err != nil {
			return nil, err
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
	var null *os.File
	if needNull {
		f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			return nil, err
		}
		null = f
		parentEnds = append(parentEnds, f)
	}
	var pump *stdinPump
	switch in := opts.Stdin.(type) {
	case nil:
	case *os.File:
		cmds[0].Stdin = in
	default:
		r, w, err := os.Pipe()
		if err != nil {
			closeEnds()
			return nil, err
		}
		parentEnds = append(parentEnds, r)
		cmds[0].Stdin = r
		pump = &stdinPump{src: in, w: w}
	}
	outs := make([]io.Writer, len(cmds))
	for i := 0; i < len(cmds)-1; i++ {
		r, w, err := os.Pipe()
		if err != nil {
			closeEnds()
			pump.close()
			return nil, err
		}
		parentEnds = append(parentEnds, r, w)
		outs[i] = w
		cmds[i+1].Stdin = r
	}
	outs[len(cmds)-1] = stdout
	procs := make([]*Process, len(cmds))
	for i, c := range cmds {
		out, errw := outs[i], io.Writer(stderr)
		if i < len(opts.Redirects) {
			for _, r := range opts.Redirects[i] {
				switch r {
				case StdoutToNull:
					out = null
				case StderrToStdout:
					errw = out
				}
			}
		}
		c.Stdout, c.Stderr = out, errw
		procs[i] = Harden(opts.Tier, c)
	}

	killAll := func() {
		for i := len(procs) - 1; i >= 0; i-- {
			_ = procs[i].Kill()
		}
		pump.close()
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
	closeEnds()
	pump.start()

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
		err, kerr := p.wait()
		st := Stage{ExitCode: -1, Cleanup: kerr}
		if ps := p.Cmd.ProcessState; ps != nil {
			st.ExitCode = ps.ExitCode()
			st.Signal = exitSignal(ps)
		}
		var ee *exec.ExitError
		if err != nil && !errors.As(err, &ee) {
			st.Err = err
		}
		res.Stages[i] = st
	}
	pump.close()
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

type stdinPump struct {
	src  io.Reader
	w    *os.File
	once sync.Once
}

func (s *stdinPump) start() {
	if s == nil {
		return
	}
	go func() {
		_, _ = io.Copy(s.w, s.src)
		s.close()
	}()
}

func (s *stdinPump) close() {
	if s == nil {
		return
	}
	s.once.Do(func() { _ = s.w.Close() })
}

func isSudo(path string) bool { return launcherName(filepath.Base(path)) == "sudo" }

func launcherName(base string) string {
	b := strings.ToLower(base)
	for _, ext := range []string{".exe", ".com"} {
		b = strings.TrimSuffix(b, ext)
	}
	return b
}

func orDefault(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}

type CappedBuffer struct {
	mu    sync.Mutex
	buf   []byte
	max   int
	total int64
}

func NewCappedBuffer(max int) *CappedBuffer { return &CappedBuffer{max: max} }

func (b *CappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += int64(len(p))
	if room := b.max - len(b.buf); room > 0 {
		b.buf = append(b.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

func (b *CappedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf...)
}

func (b *CappedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total > int64(len(b.buf))
}

func (b *CappedBuffer) Total() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}
