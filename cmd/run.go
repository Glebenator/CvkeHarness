package cmd

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/httputil"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/memory"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/recovery"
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

// sessionHost is the one label this session uses for the machine it acts
// on: the status header, the agent's cards and grants, the typed tools'
// cards and the shell's assessment all say it.
const sessionHost = "localhost"

// closeWait bounds how long closing a session waits for a cancelled turn
// to unwind before it leaves the state store to process exit (a variable
// for tests).
var closeWait = 5 * time.Second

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

// newRegistry builds the tool registry (a test seam).
var newRegistry = tools.NewDefaultRegistry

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
When stdin is not a terminal, or with --unattended, they are skipped
(nothing is queued for later yet); they are never approved automatically.`,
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
	f.IntVar(&o.maxSteps, "max-steps", agent.DefaultMaxSteps, "maximum primary model requests per turn (advisor calls and HTTP retries are not counted)")
	f.BoolVar(&o.unattended, "unattended", false, "no operator present: require the sandbox and skip actions that need approval")
	f.StringVar(&o.promptDump, "prompt-dump", "", "append every model request and response, primary and advisor (masked), to this private file outside the working directory")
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
	switch {
	case o.unattended:
		r.skipped = "Skipped. This action requires approval."
	case !interactiveIn:
		r.noTerminal = true
	}
	sess, err := openSession(ctx, o, in, errOut, interactiveIn, r)
	if err != nil {
		return err
	}
	defer sess.close()
	r.status("%s", sess.header)
	for _, n := range sess.notices {
		r.notice(n)
	}

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	if !repl {
		err := sess.runTurn(ctx, prompt, sig, r)
		r.finish()
		sess.reportAuditFailures(r)
		return turnError(err, o.maxSteps)
	}
	return runREPL(ctx, sess, in, out, sig, r, o.maxSteps)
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
// The turn goroutine is tracked, so closing the session waits for it.
func (s *session) runTurn(parent context.Context, prompt string, sig <-chan os.Signal, r *renderer) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := make(chan error, 1)
	s.turns.Add(1)
	go func() {
		defer s.turns.Done()
		_, err := s.agent.Run(ctx, prompt)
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
	var apiErr *provider.APIError
	var netErr *net.OpError
	var urlErr *url.Error
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errExit), errors.Is(err, context.Canceled), errors.Is(err, approval.ErrOperatorCancelled):
		return errors.New("interrupted; the turn was cancelled")
	case errors.Is(err, agent.ErrStepLimit):
		return fmt.Errorf("%s; raise --max-steps (now %d) or narrow the request", capitalize(err.Error()), maxSteps)
	case errors.Is(err, agent.ErrToolCallLimit):
		return fmt.Errorf("%s; narrow the request or split it into several turns", capitalize(err.Error()))
	case errors.Is(err, agent.ErrIncompleteAnswer):
		_, why, _ := strings.Cut(err.Error(), ": ")
		return fmt.Errorf("%s; ask for a shorter answer or raise the model's output limit", capitalize(why))
	case errors.Is(err, agent.ErrToolCrashed):
		return errors.New("A tool crashed and the turn was stopped; its outcome is unknown, so check what it was doing before retrying")
	case errors.Is(err, agent.ErrContextBudget):
		return fmt.Errorf("%v; start a new session or ask for less output", err)
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("The model provider did not answer in time")
	case errors.As(err, &apiErr):
		return providerError(apiErr)
	case errors.As(err, &netErr), errors.As(err, &urlErr):
		return fmt.Errorf("Could not reach the model provider: %s; check the connection's base_url with \"cvkeharness doctor\"", safeLine(err.Error()))
	default:
		return errors.New(safeLine(err.Error()))
	}
}

// providerError explains a provider's error response without dumping its
// body: the status, whether it was retried, a short server message unless
// it is markup, and a setup hint only for credential or endpoint errors.
func providerError(e *provider.APIError) error {
	var b strings.Builder
	if e.Status == 0 {
		b.WriteString("The model provider reported an error while streaming its answer.")
	} else {
		fmt.Fprintf(&b, "The model provider returned HTTP %d", e.Status)
		if e.Status == http.StatusTooManyRequests || e.Status >= 500 {
			fmt.Fprintf(&b, " after %d attempts", httputil.DefaultRetryPolicy().MaxAttempts)
		}
		b.WriteString(".")
	}
	if msg := strings.TrimSpace(e.Message); msg != "" && !strings.HasPrefix(msg, "<") && !strings.Contains(strings.ToLower(msg), "<html") &&
		msg != "empty response body" {
		b.WriteString(" It said: " + clipRunes(safeLine(msg), 200))
	}
	switch e.Status {
	case http.StatusUnauthorized, http.StatusForbidden:
		b.WriteString(" Check the connection's api_key with \"cvkeharness doctor\".")
	case http.StatusNotFound:
		b.WriteString(" Check the connection's base_url and the model name with \"cvkeharness doctor\".")
	}
	return errors.New(b.String())
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func runREPL(ctx context.Context, s *session, in io.Reader, out io.Writer, sig <-chan os.Signal, r *renderer, maxSteps int) error {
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
		err := s.runTurn(ctx, line, sig, r)
		r.finish()
		s.reportAuditFailures(r)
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
	agent   *agent.Agent
	store   *state.Store
	auth    authority.Authority
	header  string
	notices []string
	// turns tracks running turn goroutines; close waits for them.
	turns sync.WaitGroup
	// auditLost is the automatic audit failure count already reported.
	auditLost uint64
}

// close releases the session. A turn abandoned by a second Ctrl-C may
// still be unwinding; the agent and the state store are closed only once
// it has returned, and otherwise left to process exit.
func (s *session) close() {
	finished := make(chan struct{})
	go func() {
		s.turns.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(closeWait):
		return
	}
	if s.agent != nil {
		_ = s.agent.Close()
	}
	if s.store != nil {
		_ = s.store.Close()
	}
}

// reportAuditFailures prints a notice when automatic audit events (grant
// minted, consumed, revoked, tamper) were lost since the last check.
func (s *session) reportAuditFailures(r *renderer) {
	rep, ok := s.auth.(authority.AuditFailureReporter)
	if !ok {
		return
	}
	count, last := rep.AuditFailures()
	if count <= s.auditLost {
		return
	}
	msg := fmt.Sprintf("%d audit events could not be recorded", count-s.auditLost)
	if last != nil {
		msg += ": " + last.Error()
	}
	s.auditLost = count
	r.notice(msg + "; run \"cvkeharness doctor\"")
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
	// Refuse an unusable configuration before creating any state or the
	// grant key.
	if err := cfg.CheckReady(); err != nil {
		return nil, fmt.Errorf("%w; fix connections: or models: in config.yaml and check it with \"cvkeharness doctor\"", err)
	}
	dir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("home directory: %w", err)
	}
	set := protected.New(home)
	workDir, err := resolveWorkDir(o.workDir, set)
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
	s.auth = auth
	bindings, err := cfg.BuildProviderBindings(ctx, providerFactory(auth))
	if err != nil {
		return nil, fmt.Errorf("%w; fix connections: or models: in config.yaml", err)
	}
	runner := newSandboxRunner()
	host, _ := os.Hostname()
	if strings.TrimSpace(host) == "" {
		host = sessionHost
	}
	defaults := tools.DefaultsConfig{
		Config: cfg, Authority: auth, Sandbox: runner, Unattended: o.unattended,
		Home: home, WorkDir: workDir, Host: host,
	}
	if cfg.Recovery != nil && !recovery.Supported() {
		s.notices = append(s.notices, "recovery is unavailable on this platform")
	} else if cfg.Recovery != nil {
		engine, recoveryErr := recovery.New(ctx, s.store, cfg.Recovery.Options(policy.Hash))
		if recoveryErr != nil {
			s.notices = append(s.notices, "recovery unavailable: "+recoveryErr.Error())
		} else {
			defaults.Recovery = engine
		}
	}
	var env string
	var reference func(context.Context) (string, error)
	if cfg.Target == nil {
		s.notices = append(s.notices, "operational memory is disabled. Enroll a target with cvkeharness memory targets add and set target.id and target.environment in config.yaml")
	} else {
		env = cfg.Target.Environment
		target := memory.TargetRef{ID: cfg.Target.ID, Environment: env}
		mem, err := memory.New(ctx, s.store, auth, memory.Options{})
		if err != nil {
			return nil, fmt.Errorf("operational memory: %w", err)
		}
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return nil, fmt.Errorf("generate memory session ID: %w", err)
		}
		output := policy.Int(sp.SettingMaxOutputBytes)
		defaults.Memory = tools.MemoryToolsConfig{
			Store: mem, Target: target, SessionID: hex.EncodeToString(id), OutputBytes: output,
			Taint: func() []approval.TaintSource { return s.agent.Taint() },
		}
		reference = func(ctx context.Context) (string, error) {
			recall, err := mem.Retrieve(ctx, target, memory.RetrieveOptions{MaxBytes: min(output, memory.DefaultRecallBytes)})
			return recall.Prompt, err
		}
	}
	reg, err := newRegistry(ctx, defaults)
	if err != nil {
		return nil, err
	}
	var broker approval.Broker
	switch {
	case o.unattended:
		broker = approval.NewDeferredBroker()
		s.notices = append(s.notices, "unattended: actions that need approval are skipped, not queued; nothing is approved automatically")
	default:
		broker = approval.NewCLIBroker(in, errOut)
		if !interactiveIn {
			s.notices = append(s.notices, "stdin is not a terminal: actions that need approval are skipped, never approved automatically")
		}
	}
	for _, w := range cfg.EnvPassthroughWarnings() {
		s.notices = append(s.notices, "env_passthrough: "+w)
	}
	s.agent, err = agent.New(agent.Options{
		Model: bindings.Primary, Advisor: bindings.Fast, Registry: reg, Authority: auth, Broker: broker,
		Observer: obs, Host: host, Environment: env, Reference: reference, WorkDir: workDir, Unattended: o.unattended, MaxSteps: o.maxSteps,
		MaxOutputBytes: policy.Int(sp.SettingMaxOutputBytes), PromptDumpPath: o.promptDump, Protected: &set,
	})
	if err != nil {
		return nil, err
	}
	s.header = statusHeader(runner.Status(), cfg.EffectiveSandboxMode(o.unattended), policy, bindings.Primary.ID, host)
	return s, nil
}

func resolveWorkDir(dir string, set protected.Set) (string, error) {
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
	if reason, denied := set.Denied(abs); denied {
		return "", usageError("--workdir %s is a protected location (%s); choose a directory the tools may read", abs, reason)
	}
	return abs, nil
}

func statusHeader(st sandbox.Status, mode config.SandboxMode, policy sp.EffectivePolicy, model, host string) string {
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
	return safeLine(fmt.Sprintf("cvkeharness run · host %s (this machine) · %s · profile %s · model %s", host, box, policy.Profile, model))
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
		case "anthropic":
			return provider.NewAnthropic(provider.AnthropicConfig{BaseURL: base, APIKey: key}), nil
		case "codex":
			return nil, fmt.Errorf("connection %q: the codex provider is not supported in v2; use an anthropic, openai, openrouter or lmstudio connection", id)
		default:
			return nil, fmt.Errorf("connection %q: provider %q is not supported by \"cvkeharness run\"; use an anthropic, openai, openrouter or lmstudio connection", id, conn.Provider)
		}
	}
}
