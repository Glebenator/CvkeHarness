package shell

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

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
}

type executionMode string

const (
	confined      executionMode = "confined"
	unconfined    executionMode = "unconfined"
	remoteRead    executionMode = "remote read"
	approvedShell executionMode = "approved shell"
	approvedSudo  executionMode = "approved sudo"
)

var ErrApprovalRequired = errors.New("shell requires explicit approval for this execution")
var ErrDenied = errors.New("shell execution denied")

// Execution seals classifier output and executable identities for one command.
type Execution struct {
	assessment Assessment
	engine     *Engine
	mode       executionMode
	stages     []Stage
	digest     [32]byte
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

func (x *Execution) Confined() bool   { return x.mode == confined }
func (x *Execution) Digest() [32]byte { return x.digest }

// NeedsApproval also covers the broker's Tier 0 confinement requirement.
// Caller-supplied target and taint can raise the broker's floor further.
func (x *Execution) NeedsApproval() bool {
	return !x.Confined() || x.assessment.Decision != sp.DecisionAllow
}

func cloneStages(stages []Stage) []Stage {
	out := make([]Stage, len(stages))
	for i, s := range stages {
		out[i] = Stage{Argv: slices.Clone(s.Argv), Redirects: slices.Clone(s.Redirects)}
	}
	return out
}

type approvalKey struct{}
type approvalPermit struct {
	digest [32]byte
	spent  atomic.Bool
}

// WithApproval is for trusted Go callers after the human broker and Authority
// have approved and consumed a grant bound to Digest. The model registry has
// no access to this context key. A permit is single-use even across goroutines.
func WithApproval(ctx context.Context, digest [32]byte) context.Context {
	return context.WithValue(ctx, approvalKey{}, &approvalPermit{digest: digest})
}

// Preflight checks the current host against the expanded assessment, prepares
// an execution description, and binds its runtime mode to the approval
// digest. It does not create a child or write anything.
func (engine *Engine) Preflight(command string) (*Execution, error) {
	snapshot := *engine
	x := &Execution{
		engine:     &snapshot,
		assessment: AssessShellCommand(command, snapshot.Policy, snapshot.Options),
	}
	a := &x.assessment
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

func (x *Execution) checkPaths() []string {
	a, opts := &x.assessment, x.engine.Options
	paths := append([]string{opts.Dir}, a.paths...)
	var bindings []string
	seen := make(map[string]bool)
	for _, p := range paths {
		if p == "" || p == "-" || seen[p] {
			continue
		}
		seen[p] = true
		abs := p
		if !filepath.IsAbs(p) {
			abs = opts.Dir + string(filepath.Separator) + p
		}
		lexical := filepath.Clean(abs)
		protectCritical := x.engine.Policy.Bool(sp.SettingProtectCritical)
		if p == opts.Dir && deniedPath(lexical, opts, protectCritical) {
			x.addRuntimeEffect(sp.SettingCredentialAccess, "working directory is protected", lexical)
		}
		real := resolveTarget(abs)
		if real == "" {
			continue
		}
		bindings = append(bindings, abs, real)
		fi, _ := os.Stat(real)
		if !rawPath(lexical) && (rawPath(real) || (fi != nil && fi.Mode()&os.ModeDevice != 0)) {
			x.addRuntimeEffect(sp.SettingRawDeviceAccess, "path resolves to a raw device", real)
		}
		if deniedPath(real, opts, protectCritical) && !deniedPath(lexical, opts, protectCritical) {
			x.addRuntimeEffect(sp.SettingCredentialAccess, "path resolves to a protected or credential-bearing path", real)
		}
		if protectCritical && criticalMutation(real, opts.Home) && !criticalMutation(lexical, opts.Home) &&
			slices.ContainsFunc(a.Effects, func(e sp.Effect) bool {
				return e.Target == secrets.Mask(lexical) && filesystemChange(e.Setting)
			}) {
			x.addRuntimeEffect(sp.SettingUnknownCommands, "mutation resolves to a critical path", real)
		}
	}
	return bindings
}

func filesystemChange(setting string) bool {
	switch setting {
	case sp.SettingFileAppend, sp.SettingFileCreate, sp.SettingFileDelete, sp.SettingFileOverwrite:
		return true
	default:
		return false
	}
}

// A newly created leaf has no realpath yet. Resolve its existing parents
// without cleaning away ".." before it has been interpreted at a symlink.
func resolveTarget(abs string) string {
	var suffix []string
	for {
		real, err := filepath.EvalSymlinks(abs)
		if err == nil {
			slices.Reverse(suffix)
			return filepath.Join(append([]string{real}, suffix...)...)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return ""
		}
		abs = strings.TrimRight(abs, string(filepath.Separator))
		dir, base := filepath.Split(abs)
		if dir == "" || base == ".." {
			return ""
		}
		suffix = append(suffix, base)
		abs = dir
	}
}

func (x *Execution) addRuntimeEffect(setting, detail, target string) {
	a := &x.assessment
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
		r, err := proc.Resolve(base)
		if err != nil {
			x.addRuntimeEffect(sp.SettingUnknownCommands, "allowlisted command is unavailable on the trusted PATH", arg)
			return fmt.Errorf("%w: %s", proc.ErrNotFound, secrets.Mask(base))
		}
		match := r.SystemOwned && filepath.Base(r.RealPath) == base && !proc.IsPrivilegeLauncher(r.RealPath)
		if arg != base {
			qualified, err := proc.Resolve(arg)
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
	if a.localPrivilege || slices.ContainsFunc(a.executables, x.isLauncher) {
		return fmt.Errorf("%w: a privilege launcher requires a standalone proc.SudoArgv invocation", ErrDenied)
	}
	shell := "/bin/sh"
	if a.bashOnly {
		shell = "/bin/bash"
	}
	r, err := proc.Resolve(shell)
	if err != nil || !r.SystemOwned {
		return errors.New("system-owned approval shell is unavailable")
	}
	x.mode = approvedShell
	// Execute exactly the approved bytes. The POSIX shell is used for the
	// common grammar and a fixed Bash is used for Bash-only syntax.
	if a.bashOnly {
		x.stages = []Stage{{Argv: []string{r.RealPath, "--noprofile", "--norc", "-c", command}}}
	} else {
		x.stages = []Stage{{Argv: []string{r.RealPath, "-c", command}}}
	}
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
	ExitCode  int
}

// Run executes a preflighted description. Only the direct route can run
// without a human permit. The command string is never passed to a shell from
// that route. Tier A preparation failure aborts the invocation before Start.
func (x *Execution) Run(ctx context.Context) (Output, error) {
	if x == nil || x.mode == "" || x.digest == ([32]byte{}) || x.assessment.Decision == sp.DecisionDeny {
		return Output{}, ErrDenied
	}
	permit, _ := ctx.Value(approvalKey{}).(*approvalPermit)
	if x.NeedsApproval() || permit != nil {
		if permit == nil || permit.digest != x.digest || !permit.spent.CompareAndSwap(false, true) {
			return Output{}, ErrApprovalRequired
		}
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
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmds := make([]*exec.Cmd, 0, len(x.stages))
	for _, stage := range x.stages {
		vars := slices.Clone(env.Vars)
		if (x.mode == confined || x.mode == unconfined) && filepath.Base(stage.Argv[0]) == "git" {
			vars = gitEnv(vars)
		}
		if x.Confined() {
			p, err := x.runner().Prepare(ctx, sandbox.Spec{
				Tier: sandbox.TierA, Argv: slices.Clone(stage.Argv), Dir: x.engine.Options.Dir,
				Env: vars, ReadRoots: append([]string{x.engine.Options.Dir}, x.engine.ReadRoots...),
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

	// Capture a bounded margin so masking normally sees the complete token
	// before clipping the model-facing output. Fully saturated streams
	// are withheld because a secret may span the capture boundary.
	opts := proc.Options{Tier: tier, StdoutCap: limit + 4096, StderrCap: limit + 4096}
	var r *proc.Result
	if slices.ContainsFunc(x.stages, func(s Stage) bool { return len(s.Redirects) > 0 }) {
		r, err = runRedirected(ctx, opts, cmds, x.stages)
	} else {
		r, err = proc.Run(ctx, opts, cmds...)
	}
	if err != nil {
		return Output{}, fmt.Errorf("shell start: %s", secrets.Mask(err.Error()))
	}
	out := x.output(r, limit)
	for _, stage := range r.Stages {
		if stage.Err != nil {
			return out, fmt.Errorf("shell process: %s", secrets.Mask(stage.Err.Error()))
		}
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, nil
}

func (x *Execution) output(r *proc.Result, cap int) Output {
	exit := r.ExitCode()
	header := fmt.Sprintf("Exit status %d\n", exit)
	if !x.Confined() {
		header = "UNCONFINED\n" + header
	}
	stdout := captureText(r.Stdout, r.StdoutTruncated)
	stderr := captureText(r.Stderr, r.StderrTruncated)
	var body strings.Builder
	body.WriteString(stdout)
	if stderr != "" {
		if body.Len() > 0 && !strings.HasSuffix(stdout, "\n") {
			body.WriteByte('\n')
		}
		body.WriteString("stderr:\n")
		body.WriteString(stderr)
	}
	out := header + secrets.Mask(body.String())
	truncated := r.StdoutTruncated || r.StderrTruncated || len(out) > cap
	if len(out) > cap {
		out = out[:cap]
		for !utf8.ValidString(out) {
			out = out[:len(out)-1]
		}
	}
	taint := "shell:localhost"
	if x.assessment.Host != "localhost" {
		taint = "shell:ssh:" + secrets.Mask(x.assessment.Host)
	}
	return Output{Text: out, Truncated: truncated, Taint: taint, Confined: x.Confined(), ExitCode: exit}
}

func captureText(data []byte, clipped bool) string {
	if clipped {
		return "[stream exceeded capture limit]\n"
	}
	return strings.ToValidUTF8(string(data), "\uFFFD")
}
