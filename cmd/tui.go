package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/tui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

type tuiOptions struct {
	workDir, promptDump string
	maxSteps            int
}

// Test seams for cmd/tui_test.go.
var (
	runTUIProgram = func(m tea.Model, in io.Reader, out io.Writer) error {
		_, err := tea.NewProgram(m, tea.WithInput(in), tea.WithOutput(out), tea.WithAltScreen()).Run()
		return err
	}
	tuiIsTerminal = isTerminal
)

func init() { rootCmd.AddCommand(newTUICmd()) }

func newTUICmd() *cobra.Command {
	var o tuiOptions
	c := &cobra.Command{
		Use:   "tui",
		Short: "Open the full-screen terminal UI",
		Long:  "Open the full-screen CvkeHarness terminal UI. Requires an interactive terminal; use \"cvkeharness run\" for pipes or non-interactive runs.",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			defer resetFlags(c.Flags())
			opts := o
			return runTUI(c, opts)
		},
	}
	c.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &exitError{code: ExitUsage, err: err} })
	f := c.Flags()
	f.StringVar(&o.workDir, "workdir", "", "working directory for tools (default: current directory)")
	f.IntVar(&o.maxSteps, "max-steps", agent.DefaultMaxSteps, "maximum primary model requests per turn")
	f.StringVar(&o.promptDump, "prompt-dump", "", "append masked model requests and responses to this private file outside the working directory")
	return c
}

func runTUI(c *cobra.Command, o tuiOptions) error {
	in, out := c.InOrStdin(), c.OutOrStdout()
	if o.maxSteps <= 0 {
		return usageError("--max-steps must be positive")
	}
	if !tuiIsTerminal(in) || !tuiIsTerminal(out) {
		return usageError("cvkeharness tui requires an interactive terminal (stdin and stdout must be a TTY); use \"cvkeharness run\" for pipes or non-interactive runs")
	}
	ctx := c.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	bridge := tui.NewEventBridge(0, 0)
	broker := tui.NewBroker()
	sess, status, err := openTUISession(ctx, o, bridge, broker)
	if err != nil {
		return err
	}
	defer sess.close()

	shell := tui.New(tui.Options{
		Runner: sess.agent, Events: bridge, Broker: broker, Status: status, InitialNotices: sess.notices,
		Plain: tui.PlainEnvironment(), TurnContext: ctx,
		FormatError: func(err error) string { return turnError(err, o.maxSteps).Error() },
		OnTurnEnd:   sess.collectAuditFailures,
	})
	defer shell.Close()
	return runTUIProgram(shell, in, out)
}

type tuiSession struct {
	agent     *agent.Agent
	store     *state.Store
	auth      authority.Authority
	notices   []string
	auditLost uint64
}

func (s *tuiSession) close() {
	if s.agent != nil {
		_ = s.agent.Close()
	}
	if s.store != nil {
		_ = s.store.Close()
	}
}

func (s *tuiSession) collectAuditFailures() []string {
	rep, ok := s.auth.(authority.AuditFailureReporter)
	if !ok {
		return nil
	}
	count, last := rep.AuditFailures()
	if count <= s.auditLost {
		return nil
	}
	msg := fmt.Sprintf("%d audit events could not be recorded", count-s.auditLost)
	if last != nil {
		msg += ": " + last.Error()
	}
	s.auditLost = count
	return []string{msg + "; run \"cvkeharness doctor\""}
}

// TODO(coordinator): openTUISession duplicates session assembly from cmd/run.go's
// openSession because openSession hardcodes approval.NewCLIBroker and does not
// expose sandbox.Status, policy, or model ID. After merge, extract a shared
// openAgentSession helper in cmd/run.go that accepts an approval.Broker and
// returns the resolved session metadata.
func openTUISession(ctx context.Context, o tuiOptions, obs agent.Observer, broker approval.Broker) (_ *tuiSession, _ tui.StatusInfo, err error) {
	cfg, err := config.Load()
	if err != nil {
		if errors.Is(err, config.ErrNoConfig) {
			return nil, tui.StatusInfo{}, fmt.Errorf("No configuration found yet.\nCreate one with \"cvkeharness config init\", add a connection and models.primary, then check it with \"cvkeharness doctor\".\n(Interactive onboarding in the TUI arrives in a later build.)")
		}
		return nil, tui.StatusInfo{}, fmt.Errorf("%w\nCheck your configuration with \"cvkeharness doctor\"", err)
	}
	policy, err := cfg.EffectiveSecurity()
	if err != nil {
		return nil, tui.StatusInfo{}, fmt.Errorf("security policy: %w; fix the security: section of config.yaml", err)
	}
	if err := cfg.CheckReady(); err != nil {
		return nil, tui.StatusInfo{}, fmt.Errorf("%w; fix connections: or models: in config.yaml and check it with \"cvkeharness doctor\"", err)
	}
	dir, err := config.Dir()
	if err != nil {
		return nil, tui.StatusInfo{}, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, tui.StatusInfo{}, fmt.Errorf("home directory: %w", err)
	}
	set := protected.New(home)
	workDir, err := resolveWorkDir(o.workDir, set)
	if err != nil {
		return nil, tui.StatusInfo{}, err
	}

	s := &tuiSession{}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	if s.store, err = state.Open(filepath.Join(dir, "state.db")); err != nil {
		return nil, tui.StatusInfo{}, fmt.Errorf("open state: %w; run \"cvkeharness doctor\"", err)
	}
	if s.auth, err = authority.New(ctx, s.store, authority.Options{Policy: policy, ResolveSecret: cfg.SecretResolver().ResolveSecret}); err != nil {
		return nil, tui.StatusInfo{}, fmt.Errorf("authority: %w; run \"cvkeharness doctor\"", err)
	}
	bindings, err := cfg.BuildProviderBindings(ctx, providerFactory(s.auth))
	if err != nil {
		return nil, tui.StatusInfo{}, fmt.Errorf("%w; fix connections: or models: in config.yaml", err)
	}
	runner := newSandboxRunner()
	reg, err := newRegistry(ctx, tools.DefaultsConfig{Config: cfg, Authority: s.auth, Sandbox: runner, Home: home, WorkDir: workDir, Host: sessionHost})
	if err != nil {
		return nil, tui.StatusInfo{}, err
	}
	for _, w := range cfg.EnvPassthroughWarnings() {
		s.notices = append(s.notices, "env_passthrough: "+w)
	}
	s.agent, err = agent.New(agent.Options{
		Model: bindings.Primary, Advisor: bindings.Fast, Registry: reg, Authority: s.auth, Broker: broker,
		Observer: obs, Host: sessionHost, WorkDir: workDir, MaxSteps: o.maxSteps,
		MaxOutputBytes: policy.Int(sp.SettingMaxOutputBytes), PromptDumpPath: o.promptDump, Protected: &set,
	})
	if err != nil {
		return nil, tui.StatusInfo{}, err
	}
	sbx := runner.Status()
	mode := cfg.EffectiveSandboxMode(false)
	status := tui.StatusInfo{Target: approval.Target{Host: sessionHost}, Sandbox: sbx, SandboxMode: mode, Taint: s.agent.Taint(), Profile: policy.Profile, Model: bindings.Primary.ID}
	if !sbx.Available {
		s.notices = append(s.notices, sandboxUnavailableNotice(sbx, mode))
	}
	return s, status, nil
}

func sandboxUnavailableNotice(st sandbox.Status, mode config.SandboxMode) string {
	msg := "Sandbox unavailable (UNCONFINED)"
	if st.Reason != "" {
		msg += ": " + st.Reason
	}
	if mode == config.SandboxRequired {
		return msg + "; sandbox mode is required, so confined reads are refused"
	}
	return msg + "; reads require approval"
}
