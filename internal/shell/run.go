// Implements Engine preflight, approval digest binding, execution routing, and sandboxed running.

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
	"slices"
	"sync/atomic"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type Engine struct {
	Options         Options
	Policy          sp.EffectivePolicy
	Sandbox         sandbox.Runner
	AllowUnconfined bool
	Env             proc.EnvOptions
	ReadRoots       []string
	CacheDir        string
	UserPath        []string
	Resolve         func(name string) (proc.Resolved, error)
	Scene           *Scene
}

func (engine *Engine) resolve(name string) (proc.Resolved, error) {
	if engine.Resolve != nil {
		return engine.Resolve(name)
	}
	return engine.system(name)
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
	ErrApprovalRequired = errors.New("shell requires explicit approval for this execution")
	ErrDenied           = errors.New("shell execution denied")
	ErrDialect          = errors.New("shell dialect unavailable")
	ErrAlreadyRun       = errors.New("shell execution already ran; preflight it again")
)

type Approver func(ctx context.Context, digest [32]byte) (bool, error)

type Execution struct {
	assessment  Assessment
	engine      *Engine
	mode        executionMode
	stages      []Stage
	interpreter string
	resolved    map[string]string
	reals       map[string]string
	digest      [32]byte
	ran         atomic.Bool
	forced      atomic.Bool
	access      Access
	route       Route
	routeReason string
	writeRoots  []string
	deletes     []DeleteTarget
	scripts     []Script
	pushes      []pushState
	gitStates   []GitState
	credentials []CredentialFiles
	gitStatuses map[string]gitStatusResult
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

func (x *Execution) ResolvedPaths() map[string]string { return maps.Clone(x.resolved) }

func (x *Execution) Confined() bool { return x.mode == confined }

func (x *Execution) Digest() [32]byte { return x.digest }

func (x *Execution) Interpreter() string { return x.interpreter }

func (x *Execution) NeedsApproval() bool {
	if x.auto() {
		return x.forced.Load() || !x.runsSilently()
	}
	return x.forced.Load() || !x.Confined() || x.assessment.Decision != sp.DecisionAllow
}

func (x *Execution) RequireApproval() { x.forced.Store(true) }

func cloneStages(stages []Stage) []Stage {
	out := make([]Stage, len(stages))
	for i, s := range stages {
		out[i] = Stage{Argv: slices.Clone(s.Argv), Redirects: slices.Clone(s.Redirects)}
	}
	return out
}

func (engine *Engine) Preflight(command string) (*Execution, error) {
	return engine.PreflightAccess(command, AccessDefault)
}

func (engine *Engine) PreflightAccess(command string, access Access) (*Execution, error) {
	x, err := engine.preflight(command, access)
	x.markDenied(err)
	return x, err
}

func (engine *Engine) preflight(command string, access Access) (*Execution, error) {
	snapshot := *engine
	snapshot.Options = snapshot.Options.cleaned()
	x := &Execution{
		engine:     &snapshot,
		assessment: AssessShellCommand(command, snapshot.Policy, snapshot.Options),
		access:     access,
	}
	a := &x.assessment
	if err := x.checkAccess(); err != nil {
		return x, err
	}
	if err := x.findRoute(); err != nil {
		return x, err
	}
	if len(a.sudo) == 0 && (a.localPrivilege || slices.ContainsFunc(a.executables, x.isLauncher)) {
		return x, fmt.Errorf("%w: run sudo as the first word of the command (sudo -n <command>); wrappers around sudo are not supported", ErrDenied)
	}
	if a.Blocked {
		return x, fmt.Errorf("%w%s", ErrDenied, a.blockedWhy())
	}
	if a.Decision == sp.DecisionDeny {
		return x, ErrDenied
	}
	if !filepath.IsAbs(snapshot.Options.Dir) {
		return x, errors.New("shell requires an absolute working directory")
	}

	pathBindings := x.checkPaths()
	if err := x.findRoute(); err != nil {
		return x, err
	}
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
	if err == nil {
		err = x.settle()
	}
	if err != nil {
		return x, err
	}
	binding, err := json.Marshal(struct {
		Analyzer, Command, Dir, Policy string
		Mode                           executionMode
		Stages                         []Stage
		Effects                        []sp.Effect
		Paths                          []string
		Access                         Access   `json:",omitempty"`
		Route                          Route    `json:",omitempty"`
		WriteRoots                     []string `json:",omitempty"`
		Scripts                        []string `json:",omitempty"`
		Pushes                         []string `json:",omitempty"`
		Deletes                        []string `json:",omitempty"`
		GitWork                        []string `json:",omitempty"`
		Credentials                    []string `json:",omitempty"`
	}{AnalyzerVersion, command, snapshot.Options.Dir, snapshot.Policy.Hash, x.mode, x.stages, a.Effects, pathBindings,
		x.access, x.route, x.boundRoots(), x.boundScripts(), x.boundPushes(), x.boundDeletes(), x.boundGitWork(), x.boundCredentials()})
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

const bashGuard = "if [ \"${BASH_VERSINFO[0]:-0}\" -lt 4 ]; then echo 'cvkeharness: this command needs Bash >= 4' >&2; exit 126; fi\n"

func (x *Execution) approved(command string) error {
	a := &x.assessment
	if len(a.sudo) != 0 {
		argv, err := x.engine.sudoArgv(a.sudo)
		if err != nil {
			return err
		}
		x.mode = approvedSudo
		x.stages = []Stage{{Argv: argv}}
		return nil
	}
	if !a.bashOnly {
		r, err := x.engine.system("/bin/sh")
		if err != nil || !r.SystemOwned {
			return errors.New("system-owned /bin/sh is unavailable for approved commands")
		}
		x.mode, x.interpreter = approvedShell, r.RealPath
		x.stages = []Stage{{Argv: []string{r.RealPath, "-c", command}}}
		return nil
	}
	r, err := x.engine.system("bash")
	switch {
	case err != nil || !r.SystemOwned:
		return fmt.Errorf("%w: the command uses Bash-only syntax and no system-owned Bash is on the trusted PATH; rewrite it in POSIX sh syntax", ErrDialect)
	case x.engine.goos() == "darwin" && r.RealPath == "/bin/bash":
		return fmt.Errorf("%w: the command uses Bash-only syntax, but the system Bash on macOS (/bin/bash) is version 3.2; rewrite it in POSIX sh syntax", ErrDialect)
	}
	x.mode, x.interpreter = approvedShell, r.RealPath
	x.stages = []Stage{{Argv: []string{r.RealPath, "--noprofile", "--norc", "-c", bashGuard + command}}}
	return nil
}

func (x *Execution) isLauncher(arg string) bool {
	if !filepath.IsAbs(arg) && filepath.Base(arg) != arg {
		arg = filepath.Join(x.engine.Options.Dir, arg)
	} else if r, err := x.engine.system(arg); err == nil {
		arg = r.RealPath
	}
	return proc.IsPrivilegeLauncher(arg)
}

func (x *Execution) runner() sandbox.Runner { return x.engine.runner() }

func (engine *Engine) runner() sandbox.Runner {
	if engine.Sandbox != nil {
		return engine.Sandbox
	}
	return sandbox.Default()
}

type Output struct {
	Text           string
	Truncated      bool
	Taint          string
	Confined       bool
	ExitCode       int
	StageExitCodes []int
	Failed         bool
	FailDetail     string
}

func (x *Execution) Run(ctx context.Context, approve Approver) (Output, error) {
	if x != nil && x.engine != nil && x.engine.Scene != nil {
		return Output{}, errSceneOnly
	}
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
	if x.sandboxed() {
		tier = proc.TierA
	}
	envTier := tier
	envOptions := x.engine.Env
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
	if x.auto() {
		envOptions = x.autoEnv(envOptions)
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
			case StderrNull:
				redirects[i] = append(redirects[i], proc.StderrToNull)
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
		if x.inProjectSandbox() {
			vars = x.projectEnv(vars)
		}
		if x.sandboxed() {
			p, err := x.runner().Prepare(ctx, x.sandboxSpec(stage.Argv, vars))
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
		if stage.Err != nil && !errors.Is(stage.Err, exec.ErrWaitDelay) {
			return fail("process error", fmt.Errorf("shell process: %s", secrets.Mask(stage.Err.Error())))
		}
	}
	if out.ExitCode != 0 && !x.ordinaryExit(out.ExitCode) {
		out.Failed, out.FailDetail = true, fmt.Sprintf("exit status %d", out.ExitCode)
	}
	return out, nil
}

func (x *Execution) ordinaryExit(code int) bool {
	if x.mode != confined && x.mode != unconfined || len(x.stages) == 0 {
		return false
	}
	return code == 1 && filepath.Base(x.stages[len(x.stages)-1].Argv[0]) == "grep"
}
