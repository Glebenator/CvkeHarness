package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/tui"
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

func openTUISession(ctx context.Context, o tuiOptions, obs agent.Observer, broker approval.Broker) (*session, tui.StatusInfo, error) {
	cfg, err := config.Load()
	if err != nil {
		if errors.Is(err, config.ErrNoConfig) {
			return nil, tui.StatusInfo{}, fmt.Errorf("No configuration found yet.\nCreate one with \"cvkeharness config init\", add a connection and models.primary, then check it with \"cvkeharness doctor\".\n(Interactive onboarding in the TUI arrives in a later build.)")
		}
		return nil, tui.StatusInfo{}, fmt.Errorf("%w\nCheck your configuration with \"cvkeharness doctor\"", err)
	}
	s, err := openAgentSession(ctx, cfg, sessionOptions{
		workDir: o.workDir, promptDump: o.promptDump, maxSteps: o.maxSteps,
		observer: obs, broker: broker,
	})
	if err != nil {
		return nil, tui.StatusInfo{}, err
	}
	status := tui.StatusInfo{
		Target: s.target, Sandbox: s.sandbox, SandboxMode: s.mode,
		Taint: s.agent.Taint(), Profile: s.policy.Profile, Model: s.model,
	}
	if !s.sandbox.Available {
		s.notices = append(s.notices, sandboxUnavailableNotice(s.sandbox, s.mode))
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
