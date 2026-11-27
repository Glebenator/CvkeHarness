package shell

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync/atomic"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// Engine holds the operator's immutable shell settings. A nil Sandbox uses
// the platform runner. AllowUnconfined corresponds to sandbox: preferred.
type Engine struct {
	Options         Options
	Policy          sp.EffectivePolicy
	Sandbox         sandbox.Runner
	AllowUnconfined bool
	Env             proc.EnvOptions
	ReadRoots       []string
	// Resolve finds direct-exec executables on the trusted PATH; nil means
	// proc.Resolve. Tests replace it to simulate a missing executable.
	Resolve func(name string) (proc.Resolved, error)
}

func (engine *Engine) resolve(name string) (proc.Resolved, error) {
	if engine.Resolve != nil {
		return engine.Resolve(name)
	}
	return proc.Resolve(name)
}

type executionMode string

const (
	confined      executionMode = "confined"
	unconfined    executionMode = "unconfined"
	remoteRead    executionMode = "remote read"
	approvedShell executionMode = "approved shell"
	approvedSudo  executionMode = "approved sudo"
)

var (
	// ErrApprovalRequired means the execution needs a human approval that
	// was not supplied, did not match the execution digest, or was spent.
	ErrApprovalRequired = errors.New("shell requires explicit approval for this execution")
	// ErrDenied means policy, a hard stop or a privilege rule refuses the
	// command; no approval can allow it.
	ErrDenied = errors.New("shell execution denied")
	// ErrDialect means the command needs a shell this host cannot provide
	// (Bash-only syntax without a system-owned Bash >= 4).
	ErrDialect = errors.New("shell dialect unavailable")
	// ErrAlreadyRun means Run was called again on a spent Execution.
	ErrAlreadyRun = errors.New("shell execution already ran; preflight it again")
)

// Approver consumes one human approval bound to exactly digest. It reports
// true only when this call consumed a matching, unspent approval, and must
// be safe for concurrent use (two callers racing for one approval: one
// wins).
type Approver func(ctx context.Context, digest [32]byte) (bool, error)

// Execution seals classifier output and executable identities for one command.
type Execution struct {
	assessment  Assessment
	engine      *Engine
	mode        executionMode
	stages      []Stage
	interpreter string
	// resolved maps an operand's lexical path to the different real path
	// it resolves to (through a symlink), masked; protected or refused
	// targets are never recorded.
	resolved map[string]string
	// reals maps every resolved operand's masked lexical path to its real
	// path, for the taint rule (taint.go).
	reals  map[string]string
	digest [32]byte
	ran    atomic.Bool
	// forced is set by RequireApproval: Run then consumes an approval even
	// for an execution that would not need one.
	forced atomic.Bool
}

func (x *Execution) Assessment() Assessment {
	a := x.assessment
	a.Effects = slices.Clone(a.Effects)
	a.Verdict.Reasons = slices.Clone(a.Verdict.Reasons)
	a.Verdict.Deciding = slices.Clone(a.Verdict.Deciding)
	a.Reasons = slices.Clone(a.Reasons)
	if a.Plan != nil {
		a.Plan = &Plan{Mode: a.Plan.Mode, Stages: cloneStages(a.Plan.Stages)}
	}
	return a
}

// ResolvedPaths maps the lexical (cleaned, absolute, masked) spelling of
// each operand that resolves elsewhere through a symlink to its real path.
// Operands that resolve to a protected or credential path are never
// included: their resolved name must not be shown.
func (x *Execution) ResolvedPaths() map[string]string { return maps.Clone(x.resolved) }

// Confined reports whether the command will run under Tier A confinement.
func (x *Execution) Confined() bool { return x.mode == confined }

// Digest binds the command bytes, the expanded argv, the execution mode,
// the policy and the resolved host paths. Approvals are bound to it.
func (x *Execution) Digest() [32]byte { return x.digest }

// Interpreter is the shell that will interpret the approved command bytes
// ("/bin/sh" or a Bash >= 4), or "" when no shell is involved (direct exec
// and sudo).
func (x *Execution) Interpreter() string { return x.interpreter }

// NeedsApproval also covers the broker's Tier 0 confinement requirement:
// only a confined execution the policy allows outright runs without one.
// Caller-supplied target and taint can raise the broker's floor further.
func (x *Execution) NeedsApproval() bool {
	return x.forced.Load() || !x.Confined() || x.assessment.Decision != sp.DecisionAllow
}

// RequireApproval makes Run consume an approval bound to Digest even when
// the execution would run without one (the caller's own decision was ask,
// for example after a taint lock escalated an allow). It only ever makes
// Run stricter; there is no way to undo it.
func (x *Execution) RequireApproval() { x.forced.Store(true) }

func cloneStages(stages []Stage) []Stage {
	out := make([]Stage, len(stages))
	for i, s := range stages {
		out[i] = Stage{Argv: slices.Clone(s.Argv), Redirects: slices.Clone(s.Redirects)}
	}
	return out
}

// Preflight checks the current host against the expanded assessment, prepares
// an execution description, and binds its runtime mode to the approval
// digest. It does not create a child or write anything. A non-nil error is
// a refusal no approval can lift (the returned Execution still describes
// the assessment); an execution that needs approval returns a nil error and
// NeedsApproval.
func (engine *Engine) Preflight(command string) (*Execution, error) {
	snapshot := *engine
	snapshot.Options = snapshot.Options.cleaned()
	x := &Execution{
		engine:     &snapshot,
		assessment: AssessShellCommand(command, snapshot.Policy, snapshot.Options),
	}
	a := &x.assessment
	if len(a.sudo) == 0 && (a.localPrivilege || slices.ContainsFunc(a.executables, x.isLauncher)) {
		return x, fmt.Errorf("%w: run sudo as the first word of the command (sudo -n <command>); wrappers around sudo are not supported", ErrDenied)
	}
	if a.Blocked || a.Decision == sp.DecisionDeny {
		return x, ErrDenied
	}
	if !filepath.IsAbs(snapshot.Options.Dir) {
		return x, errors.New("shell requires an absolute working directory")
	}

	pathBindings := x.checkPaths()
	if a.Decision == sp.DecisionDeny {
		return x, ErrDenied
	}
	var err error
	if a.Plan != nil {
		err = x.direct()
	}
	if err == nil && x.mode == "" {
		err = x.approved(command)
	}
	if err != nil {
		return x, err
	}
	// This digest is part of the caller's Authority payload. It includes
	// command bytes, expanded argv, effective mode, and host path identities.
	binding, err := json.Marshal(struct {
		Analyzer, Command, Dir, Policy string
		Mode                           executionMode
		Stages                         []Stage
		Effects                        []sp.Effect
		Paths                          []string
	}{AnalyzerVersion, command, snapshot.Options.Dir, snapshot.Policy.Hash, x.mode, x.stages, a.Effects, pathBindings})
	if err != nil {
		return x, err
	}
	x.digest = sha256.Sum256(binding)
	return x, nil
}

func (x *Execution) addRuntimeEffect(setting, detail, target string) {
	a := &x.assessment
	detail = secrets.Mask(detail)
	a.Effects = append(a.Effects, sp.Effect{Setting: setting, Detail: detail, Target: secrets.Mask(target)})
	a.Verdict = x.engine.Policy.Evaluate(a.Effects)
	a.Plan = nil
	a.Decision = a.Verdict.Decision
	if a.Decision == sp.DecisionAllow {
		a.Decision = sp.DecisionAsk
	}
	a.Reasons = append(a.Reasons, detail)
}

func (x *Execution) direct() error {
	a := &x.assessment
	stages := cloneStages(a.Plan.Stages)
	for i := range stages {
		arg := stages[i].Argv[0]
		base := filepath.Base(arg)
		r, err := x.engine.resolve(base)
		if err != nil {
			x.addRuntimeEffect(sp.SettingUnknownCommands, "allowlisted command is unavailable on the trusted PATH", arg)
			return fmt.Errorf("%w: %s", proc.ErrNotFound, secrets.Mask(base))
		}
		match := r.SystemOwned && filepath.Base(r.RealPath) == base && !proc.IsPrivilegeLauncher(r.RealPath)
		if arg != base {
			qualified, err := x.engine.resolve(arg)
			match = match && err == nil && qualified.RealPath == r.RealPath
		}
		if !match {
			x.addRuntimeEffect(sp.SettingUnknownCommands, "executable identity requires explicit review", arg)
			if a.Decision == sp.DecisionDeny {
				return ErrDenied
			}
			return nil
		}
		stages[i].Argv[0] = r.RealPath
		switch base {
		case "git":
			stages[i].Argv = gitArgv(stages[i].Argv)
		case "ssh":
			stages[i].Argv = sshArgv(stages[i].Argv)
		}
	}
	x.stages = stages
	switch {
	case a.Plan.Mode == RemoteRead:
		x.mode = remoteRead
	case x.runner().Status().Available:
		x.mode = confined
	case x.engine.AllowUnconfined:
		x.mode = unconfined
		a.Reasons = append(a.Reasons, "Tier A is unavailable and unconfined execution requires approval")
	default:
		return sandbox.ErrUnavailable
	}
	return nil
}

// bashGuard runs before the approved bytes when they need Bash. Bash parses
// and runs a -c string one complete command at a time, so on an older Bash
// the guard exits before any part of the approved command is parsed.
const bashGuard = "if [ \"${BASH_VERSINFO[0]:-0}\" -lt 4 ]; then echo 'cvkeharness: this command needs Bash >= 4' >&2; exit 126; fi\n"

// approved prepares the route for a human-approved command. The dialect
// rule: when Bash and POSIX parse the bytes identically (the classifier
// blocks commands they parse differently) the system /bin/sh runs them.
// Bash-only syntax runs only under a system-owned Bash >= 4 found on the
// trusted PATH: macOS's /bin/bash is 3.2 and is refused at preflight; any
// other Bash is version-checked by bashGuard before the command is parsed.
func (x *Execution) approved(command string) error {
	a := &x.assessment
	if len(a.sudo) != 0 {
		argv, err := proc.SudoArgv(proc.TierB, a.sudo)
		if err != nil {
			return err
		}
		x.mode = approvedSudo
		x.stages = []Stage{{Argv: argv}}
		return nil
	}
	if !a.bashOnly {
		r, err := proc.Resolve("/bin/sh")
		if err != nil || !r.SystemOwned {
			return errors.New("system-owned /bin/sh is unavailable for approved commands")
		}
		x.mode, x.interpreter = approvedShell, r.RealPath
		x.stages = []Stage{{Argv: []string{r.RealPath, "-c", command}}}
		return nil
	}
	r, err := proc.Resolve("bash")
	switch {
	case err != nil || !r.SystemOwned:
		return fmt.Errorf("%w: the command uses Bash-only syntax and no system-owned Bash is on the trusted PATH; rewrite it in POSIX sh syntax", ErrDialect)
	case runtime.GOOS == "darwin" && r.RealPath == "/bin/bash":
		return fmt.Errorf("%w: the command uses Bash-only syntax, but the system Bash on macOS (/bin/bash) is version 3.2; rewrite it in POSIX sh syntax", ErrDialect)
	}
	x.mode, x.interpreter = approvedShell, r.RealPath
	x.stages = []Stage{{Argv: []string{r.RealPath, "--noprofile", "--norc", "-c", bashGuard + command}}}
	return nil
}

func (x *Execution) isLauncher(arg string) bool {
	if !filepath.IsAbs(arg) && filepath.Base(arg) != arg {
		arg = filepath.Join(x.engine.Options.Dir, arg)
	} else if r, err := proc.Resolve(arg); err == nil {
		arg = r.RealPath
	}
	return proc.IsPrivilegeLauncher(arg)
}

func (x *Execution) runner() sandbox.Runner {
	if x.engine.Sandbox != nil {
		return x.engine.Sandbox
	}
	return sandbox.Default()
}

// Output is safe for the model boundary and capped at limits.output_bytes.
type Output struct {
	Text      string
	Truncated bool
	Taint     string
	Confined  bool
	// ExitCode is the last stage's status (POSIX pipeline semantics);
	// StageExitCodes has every stage's, in order.
	ExitCode       int
	StageExitCodes []int
	// Failed reports that the command ran but did not succeed: the last
	// stage exited non-zero, it timed out or was canceled, or it could not
	// be started. A non-zero status that is an ordinary answer (grep
	// exiting 1 for "no lines matched" on the direct route) is not a
	// failure; the output says so instead. FailDetail is a short reason.
	Failed     bool
	FailDetail string
}

// Run executes a preflighted description at most once. An execution that
// NeedsApproval runs only when approve consumes an approval bound to its
// Digest; any other runs without consulting approve. The command string is
// never passed to a shell on the direct route. Tier A preparation failure
// aborts the invocation before Start.
func (x *Execution) Run(ctx context.Context, approve Approver) (Output, error) {
	if x == nil || x.mode == "" || x.digest == ([32]byte{}) || x.assessment.Decision == sp.DecisionDeny {
		return Output{}, ErrDenied
	}
	if x.NeedsApproval() {
		if approve == nil {
			return Output{}, ErrApprovalRequired
		}
		ok, err := approve(ctx, x.digest)
		if err != nil {
			return Output{}, fmt.Errorf("%w: %s", ErrApprovalRequired, secrets.Mask(err.Error()))
		}
		if !ok {
			return Output{}, ErrApprovalRequired
		}
	}
	if !x.ran.CompareAndSwap(false, true) {
		return Output{}, ErrAlreadyRun
	}
	tier := proc.TierB
	if x.Confined() {
		tier = proc.TierA
	}
	envTier := tier
	envOptions := x.engine.Env
	// The preferred fallback is physically unconfined but retains the
	// smaller Tier A environment. SSH alone can use explicit passthrough.
	if x.mode == unconfined {
		envTier = proc.TierA
	}
	if envTier == proc.TierA {
		envOptions.Passthrough = nil
	}
	if x.mode == remoteRead {
		envOptions.Passthrough = slices.DeleteFunc(slices.Clone(envOptions.Passthrough), func(name string) bool {
			return name != "SSH_AUTH_SOCK"
		})
	}
	env, err := proc.Env(envTier, envOptions)
	if err != nil {
		return Output{}, err
	}
	defer env.Cleanup()

	limit := x.engine.Policy.Int(sp.SettingMaxOutputBytes)
	timeout := time.Duration(x.engine.Policy.Int(sp.SettingTimeoutSeconds)) * time.Second
	if limit <= 0 || timeout <= 0 {
		return Output{}, ErrDenied
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmds := make([]*exec.Cmd, 0, len(x.stages))
	redirects := make([][]proc.Redirect, len(x.stages))
	for i, stage := range x.stages {
		for _, r := range stage.Redirects {
			switch r {
			case StdoutNull:
				redirects[i] = append(redirects[i], proc.StdoutToNull)
			case StderrToStdout:
				redirects[i] = append(redirects[i], proc.StderrToStdout)
			default:
				return Output{}, fmt.Errorf("%w: unknown redirection %q", ErrDenied, r)
			}
		}
		vars := slices.Clone(env.Vars)
		if (x.mode == confined || x.mode == unconfined) && filepath.Base(stage.Argv[0]) == "git" {
			vars = gitEnv(vars)
		}
		if x.Confined() {
			// Every confined stage is a local read: it needs no sockets.
			p, err := x.runner().Prepare(ctx, sandbox.Spec{
				Tier: sandbox.TierA, Argv: slices.Clone(stage.Argv), Dir: x.engine.Options.Dir,
				Env: vars, ReadRoots: append([]string{x.engine.Options.Dir}, x.engine.ReadRoots...),
				Local: true,
			})
			if err != nil {
				return Output{}, err
			}
			if p == nil || p.Cmd == nil {
				return Output{}, errors.New("shell sandbox returned no command")
			}
			if p.Cleanup != nil {
				defer p.Cleanup()
			}
			cmds = append(cmds, p.Cmd)
			continue
		}
		cmd := exec.CommandContext(ctx, stage.Argv[0], stage.Argv[1:]...)
		cmd.Env, cmd.Dir = vars, x.engine.Options.Dir
		cmds = append(cmds, cmd)
	}

	// Capture a bounded margin beyond the model-facing limit so masking
	// sees whole lines (and usually whole tokens) past the clip point.
	r, err := proc.Run(ctx, proc.Options{
		Tier: tier, Timeout: timeout, Redirects: redirects,
		StdoutCap: limit + captureMargin, StderrCap: limit + captureMargin,
	}, cmds...)
	if err != nil {
		return Output{Failed: true, FailDetail: "could not start"}, fmt.Errorf("shell start: %s", secrets.Mask(err.Error()))
	}
	out := x.output(r, limit, timeout)
	fail := func(detail string, err error) (Output, error) {
		out.Failed, out.FailDetail = true, detail
		return out, err
	}
	for _, stage := range r.Stages {
		if errors.Is(stage.Err, proc.ErrSudoPassword) {
			return fail("sudo needs a password", proc.ErrSudoPassword)
		}
	}
	switch {
	case r.TimedOut:
		return fail("timed out after "+timeout.String(), fmt.Errorf("shell command timed out after %s: %w", timeout, context.DeadlineExceeded))
	case r.Canceled:
		return fail("canceled", context.Cause(ctx))
	}
	for _, stage := range r.Stages {
		// Post-exit cleanup problems and a descendant holding the output
		// open are annotated in the output; the invocation completed.
		if stage.Err != nil && !errors.Is(stage.Err, exec.ErrWaitDelay) {
			return fail("process error", fmt.Errorf("shell process: %s", secrets.Mask(stage.Err.Error())))
		}
	}
	if out.ExitCode != 0 && !x.ordinaryExit(out.ExitCode) {
		out.Failed, out.FailDetail = true, fmt.Sprintf("exit status %d", out.ExitCode)
	}
	return out, nil
}

// ordinaryExit reports a non-zero last-stage status that answers the
// question rather than signalling a failure: grep (direct route) exits 1
// when no line matched.
func (x *Execution) ordinaryExit(code int) bool {
	if x.mode != confined && x.mode != unconfined || len(x.stages) == 0 {
		return false
	}
	return code == 1 && filepath.Base(x.stages[len(x.stages)-1].Argv[0]) == "grep"
}
