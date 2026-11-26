package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/provider"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

// Exit codes of cvkeharness run.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
	// ExitPolicyTripwire is reserved for the policy-change tripwire
	// (plan 2.6, S3-02): a daemon exits with it until the operator acks
	// the new policy hash.
	ExitPolicyTripwire = 78
)

const maxPromptBytes = 1 << 20

// exitError carries a process exit code through cobra.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }
func (e *exitError) ExitCode() int { return e.code }

func usageError(format string, args ...any) error {
	return &exitError{code: ExitUsage, err: fmt.Errorf(format, args...)}
}

// newSandboxRunner is the Tier A runner (a test seam).
var newSandboxRunner = sandbox.Default

type runOptions struct {
	file       string
	workDir    string
	maxSteps   int
	unattended bool
	promptDump string
}

func init() { rootCmd.AddCommand(newRunCmd()) }

func newRunCmd() *cobra.Command {
	var o runOptions
	c := &cobra.Command{
		Use:   "run [prompt]",
		Short: "Run the agent on one prompt, or interactively",
		Long: `Run the agent on one prompt and stream its answer:

  cvkeharness run "why is the disk full?"
  cvkeharness run --file task.txt
  echo "check nginx" | cvkeharness run

With no prompt on a terminal it starts a simple interactive session (type
/exit or press Ctrl-D to leave; Ctrl-C cancels the current turn, a second
Ctrl-C exits).

Actions that need approval are shown as an Effect Card on the terminal.
When stdin is not a terminal they are rejected, and with --unattended they
are queued for operator approval; they are never approved automatically.`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return usageError("run takes at most one prompt argument (quote it); got %d", len(args))
			}
			return nil
		},
		RunE: func(c *cobra.Command, args []string) error {
			defer resetFlags(c.Flags())
			opts := o
			return runAgent(c, args, opts)
		},
	}
	c.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &exitError{code: ExitUsage, err: err} })
	f := c.Flags()
	f.StringVarP(&o.file, "file", "f", "", "read the prompt from this file")
	f.StringVar(&o.workDir, "workdir", "", "working directory for tools (default: current directory)")
	f.IntVar(&o.maxSteps, "max-steps", agent.DefaultMaxSteps, "maximum model calls per turn")
	f.BoolVar(&o.unattended, "unattended", false, "no operator present: require the sandbox and queue approvals instead of prompting")
	f.StringVar(&o.promptDump, "prompt-dump", "", "append every model request and response (masked) to this file")
	return c
}

// resetFlags restores defaults so a reused command tree (tests) starts clean.
func resetFlags(fs *pflag.FlagSet) {
	fs.VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
}

func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func runAgent(c *cobra.Command, args []string, o runOptions) error {
	in, out, errOut := c.InOrStdin(), c.OutOrStdout(), c.ErrOrStderr()
	interactiveIn := isTerminal(in)
	if o.maxSteps <= 0 {
		return usageError("--max-steps must be positive")
	}
	if len(args) == 1 && o.file != "" {
		return usageError("give the prompt as an argument or with --file, not both")
	}
	var prompt string
	switch {
	case len(args) == 1:
		prompt = args[0]
	case o.file != "":
		data, err := readCapped(o.file)
		if err != nil {
			return err
		}
		prompt = data
	case o.unattended && interactiveIn:
		return usageError("--unattended needs a prompt: pass it as an argument, with --file, or on stdin")
	case !interactiveIn:
		data, err := io.ReadAll(io.LimitReader(in, maxPromptBytes+1))
		if err != nil {
			return fmt.Errorf("read prompt from stdin: %w", err)
		}
		if len(data) > maxPromptBytes {
			return usageError("prompt on stdin is larger than %d bytes", maxPromptBytes)
		}
		prompt = string(data)
	}
	repl := len(args) == 0 && o.file == "" && interactiveIn
	if !repl && strings.TrimSpace(prompt) == "" {
		return usageError("the prompt is empty; pass it as an argument, with --file, or on stdin")
	}

	ctx := c.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	r := newRenderer(out, errOut)
	sess, err := openSession(ctx, o, in, errOut, interactiveIn, r)
	if err != nil {
		return err
	}
	defer sess.close()
	r.status("%s", sess.header)
	if sess.notice != "" {
		r.notice(sess.notice)
	}

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	if !repl {
		err := runTurn(ctx, sess.agent, prompt, sig, r)
		r.finish()
		return turnError(err, o.maxSteps)
	}
	return runREPL(ctx, sess.agent, in, out, sig, r, o.maxSteps)
}

func readCapped(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", usageError("read --file: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPromptBytes+1))
	if err != nil {
		return "", fmt.Errorf("read --file: %w", err)
	}
	if len(data) > maxPromptBytes {
		return "", usageError("--file is larger than %d bytes", maxPromptBytes)
	}
	return string(data), nil
}

// errExit means the operator asked to leave with a second Ctrl-C.
var errExit = errors.New("interrupted")

// runTurn runs one turn; the first Ctrl-C cancels it, a second one returns
// errExit without waiting longer than a moment for the turn to unwind.
func runTurn(parent context.Context, a *agent.Agent, prompt string, sig <-chan os.Signal, r *renderer) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := a.Run(ctx, prompt)
		done <- err
	}()
	for {
		select {
		case err := <-done:
			return err
		case <-sig:
			if ctx.Err() == nil {
				cancel()
				r.notice("cancelling the turn (press Ctrl-C again to exit)")
				continue
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
			return errExit
		}
	}
}

// turnError turns a loop error into what the operator should do next.
func turnError(err error, maxSteps int) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errExit), errors.Is(err, context.Canceled):
		return errors.New("interrupted; the turn was cancelled")
	case errors.Is(err, agent.ErrStepLimit):
		return fmt.Errorf("%v; raise --max-steps (now %d) or narrow the request", err, maxSteps)
	case errors.Is(err, agent.ErrContextBudget):
		return fmt.Errorf("%v; start a new session or ask for less output", err)
	default:
		return fmt.Errorf("%v; check the connection's base_url, api_key and model with \"cvkeharness doctor\"", safeLine(err.Error()))
	}
}

func runREPL(ctx context.Context, a *agent.Agent, in io.Reader, out io.Writer, sig <-chan os.Signal, r *renderer, maxSteps int) error {
	r.status("Interactive session. Type /exit or press Ctrl-D to leave; Ctrl-C cancels a turn.")
	reader := bufio.NewReader(in)
	type lineResult struct {
		line string
		err  error
	}
	for {
		_, _ = io.WriteString(out, "› ")
		lines := make(chan lineResult, 1)
		go func() {
			line, err := reader.ReadString('\n')
			lines <- lineResult{line, err}
		}()
		var lr lineResult
		select {
		case lr = <-lines:
		case <-sig:
			_, _ = io.WriteString(out, "\n")
			return nil
		}
		line := strings.TrimSpace(lr.line)
		switch {
		case line == "/exit" || line == "/quit":
			return nil
		case line == "" && lr.err != nil:
			_, _ = io.WriteString(out, "\n")
			return nil
		case line == "":
			continue
		}
		err := runTurn(ctx, a, line, sig, r)
		r.finish()
		if errors.Is(err, errExit) {
			return nil
		}
		if err != nil {
			r.notice(turnError(err, maxSteps).Error())
		}
		if lr.err != nil {
			return nil
		}
	}
}

// session is everything one run needs, opened in order and closed in
// reverse.
type session struct {
	agent  *agent.Agent
	store  *state.Store
	header string
	notice string
}

func (s *session) close() {
	if s.agent != nil {
		_ = s.agent.Close()
	}
	if s.store != nil {
		_ = s.store.Close()
	}
}

func openSession(ctx context.Context, o runOptions, in io.Reader, errOut io.Writer, interactiveIn bool, obs agent.Observer) (_ *session, err error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("%w\nCreate one with \"cvkeharness config init\", add a connection and models.primary, then check it with \"cvkeharness doctor\"", err)
	}
	policy, err := cfg.EffectiveSecurity()
	if err != nil {
		return nil, fmt.Errorf("security policy: %w; fix the security: section of config.yaml", err)
	}
	dir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	workDir, err := resolveWorkDir(o.workDir)
	if err != nil {
		return nil, err
	}
	s := &session{}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	s.store, err = state.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		return nil, fmt.Errorf("open state: %w; run \"cvkeharness doctor\"", err)
	}
	auth, err := authority.New(ctx, s.store, authority.Options{Policy: policy, ResolveSecret: cfg.SecretResolver().ResolveSecret})
	if err != nil {
		return nil, fmt.Errorf("authority: %w; run \"cvkeharness doctor\"", err)
	}
	bindings, err := cfg.BuildProviderBindings(ctx, providerFactory(auth))
	if err != nil {
		return nil, fmt.Errorf("%w; fix connections: or models: in config.yaml", err)
	}
	runner := newSandboxRunner()
	reg, err := tools.NewDefaultRegistry(ctx, tools.DefaultsConfig{
		Config: cfg, Authority: auth, Sandbox: runner, Unattended: o.unattended, WorkDir: workDir,
	})
	if err != nil {
		return nil, err
	}
	var broker approval.Broker
	switch {
	case o.unattended:
		broker = approval.NewDeferredBroker()
		s.notice = "unattended: actions that need approval are queued for an operator and not run; nothing is approved automatically"
	default:
		broker = approval.NewCLIBroker(in, errOut)
		if !interactiveIn {
			s.notice = "stdin is not a terminal: actions that need approval will be rejected, never approved automatically"
		}
	}
	s.agent, err = agent.New(agent.Options{
		Model: bindings.Primary, Advisor: bindings.Fast, Registry: reg, Authority: auth, Broker: broker,
		Observer: obs, WorkDir: workDir, Unattended: o.unattended, MaxSteps: o.maxSteps,
		MaxOutputBytes: policy.Int(sp.SettingMaxOutputBytes), PromptDumpPath: o.promptDump,
	})
	if err != nil {
		return nil, err
	}
	s.header = statusHeader(runner.Status(), cfg.EffectiveSandboxMode(o.unattended), policy, bindings.Primary.ID)
	return s, nil
}

func resolveWorkDir(dir string) (string, error) {
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("working directory: %w; pass --workdir", err)
		}
		dir = wd
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", usageError("--workdir: %v", err)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return "", usageError("--workdir %s is not a directory", abs)
	}
	return abs, nil
}

func statusHeader(st sandbox.Status, mode config.SandboxMode, policy sp.EffectivePolicy, model string) string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "localhost"
	}
	box := "sandbox " + st.Mechanism
	if st.Version != "" {
		box += " " + st.Version
	}
	if !st.Available {
		box = "sandbox UNCONFINED"
		if mode == config.SandboxRequired {
			box += " (required: confined reads are refused)"
		} else {
			box += " (reads need approval)"
		}
	}
	return safeLine(fmt.Sprintf("cvkeharness run · host %s (local) · %s · profile %s · model %s", host, box, policy.Profile, model))
}

// providerFactory builds providers for config connections, resolving API
// keys through the Authority (which registers them for masking).
func providerFactory(auth authority.Authority) func(context.Context, string, config.Connection) (provider.Provider, error) {
	return func(ctx context.Context, id string, conn config.Connection) (provider.Provider, error) {
		var key string
		if !conn.APIKey.IsZero() {
			var err error
			key, err = auth.ResolveSecret(ctx, string(conn.APIKey))
			if err != nil {
				return nil, fmt.Errorf("connection %q api_key (%s): %w", id, conn.APIKey.SafeDisplay(), err)
			}
		}
		base := conn.BaseURL
		switch conn.Provider {
		case "openai":
			return provider.NewOpenAI(provider.OpenAIConfig{Name: "openai", BaseURL: base, APIKey: key}), nil
		case "openrouter":
			if base == "" {
				base = "https://openrouter.ai/api/v1"
			}
			return provider.NewOpenAI(provider.OpenAIConfig{Name: "openrouter", BaseURL: base, APIKey: key}), nil
		case "lmstudio":
			if base == "" {
				base = "http://localhost:1234/v1"
			}
			return provider.NewOpenAI(provider.OpenAIConfig{Name: "lmstudio", BaseURL: base, APIKey: key, AllowMissingDone: true}), nil
		default:
			return nil, fmt.Errorf("connection %q: provider %q is not supported by \"cvkeharness run\" yet; use an openai, openrouter or lmstudio connection", id, conn.Provider)
		}
	}
}
