// Starts the terminal UI and connects it to agent sessions, recovery, and the scheduler.

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/tui"
	"github.com/glebenator/cvkeharness/recovery"
	"github.com/glebenator/cvkeharness/scheduler"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

type tuiOptions struct {
	workDir, promptDump string
	maxSteps            int
}

var (
	runTUIProgram = func(m tea.Model, in io.Reader, out io.Writer) error {
		_, err := tea.NewProgram(m, tea.WithInput(in), tea.WithOutput(out), tea.WithAltScreen()).Run()
		return err
	}
	tuiIsTerminal = isTerminal
)

const tuiNoHostProbesEnv = "CVKEHARNESS_TEST_NO_HOST_PROBES"

func tuiNoHostProbes() bool { return os.Getenv(tuiNoHostProbesEnv) == "1" }

var errTUIClosing = errors.New("the terminal UI is closing")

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

	plain := tui.PlainEnvironment()
	var renderer *lipgloss.Renderer
	if !plain {
		renderer = lipgloss.NewRenderer(out)
	}
	theme := tui.NewTheme(plain, renderer)
	dark := true
	if fin, ok := in.(*os.File); ok && !plain {
		if fout, ok := out.(*os.File); ok {
			dark, _ = tui.DetectBackground(fin, fout, tui.DefaultBackgroundTimeout)
		}
	}
	tui.UseBackground(&theme, dark)
	bridge := tui.NewEventBridge(0, 0)
	broker := tui.NewBroker()

	var (
		mu       sync.Mutex
		sess     *session
		jobsDB   *state.Store
		sched    *scheduler.Store
		schedErr error
		recEng   *recovery.Engine
		recConf  bool
		recNote  string
		status   tui.StatusInfo
		notices  []string
		block    tui.ChatBlock
		foreign  *state.ForeignDatabaseError
		building sync.WaitGroup
		closing  bool
		spare    = map[*session]bool{}
		kept     []string
	)
	buildCtx, cancelBuilds := context.WithCancel(ctx)
	finish := func(s *session) {
		if warning := s.close(); warning != "" {
			mu.Lock()
			kept = append(kept, warning)
			mu.Unlock()
		}
	}
	dispose := func(s *session) {
		mu.Lock()
		owned := spare[s]
		delete(spare, s)
		mu.Unlock()
		if owned {
			finish(s)
		}
	}
	defer func() {
		mu.Lock()
		closing = true
		mu.Unlock()
		cancelBuilds()
		drained := make(chan struct{})
		go func() {
			building.Wait()
			close(drained)
		}()
		select {
		case <-drained:
		case <-time.After(closeWait):
		}
		mu.Lock()
		s, db := sess, jobsDB
		left := make([]*session, 0, len(spare))
		for x := range spare {
			left = append(left, x)
		}
		clear(spare)
		mu.Unlock()
		for _, x := range left {
			finish(x)
		}
		if s != nil {
			finish(s)
		}
		if db != nil {
			_ = db.Close()
		}
		mu.Lock()
		defer mu.Unlock()
		for _, warning := range kept {
			_, _ = fmt.Fprintln(c.ErrOrStderr(), "! "+warning)
		}
	}()

	cfgHash := ""
	if dir, err := config.Dir(); err == nil {
		cfgHash, _ = config.FileHash(dir)
	}
	cfg, cfgErr := config.Load()
	if cfgErr == nil {
		cfgErr = cfg.CheckReady()
	}
	if cfgErr == nil {
		var err error
		sess, status, err = openTUISessionForConfig(ctx, cfg, o, bridge, broker)
		if err != nil {
			errors.As(err, &foreign)
			sess, block = nil, tui.ChatBlock{Kind: tui.ChatBroken, Cause: tui.ConnectionCause(err)}
		} else {
			notices = sess.notices
		}
	} else if errors.Is(cfgErr, config.ErrNoConfig) {
		block = tui.ChatBlock{Kind: tui.ChatNotConnected}
	} else {
		block = tui.ChatBlock{Kind: tui.ChatBroken, Cause: tui.ConnectionCause(cfgErr)}
	}
	if sess == nil {
		status = tui.StatusInfo{
			Target:  approval.Target{Host: localHostName()},
			Sandbox: newSandboxRunner().Status(),
			Profile: sp.ProfileReasonable,
		}
	}

	switch {
	case foreign != nil:
		schedErr = foreign
	case sess != nil && sess.store != nil:
		sched, schedErr = scheduler.New(ctx, sess.store, nil)
		recEng, recConf, recNote = openTUIRecovery(ctx, cfg, sess.store, sess.policy.Hash)
	default:
		jobsDB, sched, schedErr = openTUIJobsStore(ctx)
		if errors.As(schedErr, &foreign) {
			block = tui.ChatBlock{Kind: tui.ChatBroken, Cause: tui.ConnectionCause(schedErr)}
		}
	}

	loadAuth := func(cctx context.Context) (authority.Authority, sp.EffectivePolicy, error) {
		mu.Lock()
		var db *state.Store
		if sess != nil {
			db = sess.store
		}
		if db == nil {
			db = jobsDB
		}
		mu.Unlock()
		if db == nil {
			return nil, sp.EffectivePolicy{}, fmt.Errorf("state store unavailable")
		}
		loaded, err := config.Load()
		if err != nil {
			return nil, sp.EffectivePolicy{}, err
		}
		pol, err := loaded.EffectiveSecurity()
		if err != nil {
			return nil, sp.EffectivePolicy{}, err
		}
		auth, err := authority.New(cctx, db, authority.Options{Policy: pol})
		return auth, pol, err
	}

	var backend tui.JobsBackend
	if sched != nil || recEng != nil {
		var db *state.Store
		if sess != nil {
			db = sess.store
		} else {
			db = jobsDB
		}
		backend = tui.NewStoreJobsBackend(tui.StoreJobsOptions{
			DB: db, Scheduler: sched, Recovery: recEng, RecoveryConfigured: recConf, RecoveryNote: recNote,
			LoadPolicyAuth: loadAuth, BreakerLimits: tuiBreakerLimits(cfg),
		})
	}
	jobsView := tui.NewJobsView(tui.JobsOptions{
		Backend: backend, Theme: theme, Context: ctx, Target: status.Target,
	})
	jobsView.SetSchedulerError(schedErr)
	cfgView := tui.NewConfigView(tui.ConfigOptions{
		Theme: theme, Context: ctx, WorkDir: o.workDir, NoHostProbes: tuiNoHostProbes(), NoProjectSandbox: !hasProjectSandbox(newSandboxRunner().Status()),
		PinnedJobsCount: func(cctx context.Context, oldHash string) int {
			mu.Lock()
			current := sched
			mu.Unlock()
			if current == nil || oldHash == "" {
				return 0
			}
			jobs, err := current.List(cctx)
			if err != nil {
				return 0
			}
			n := 0
			for _, j := range jobs {
				if j.PinnedPolicyHash != nil && *j.PinnedPolicyHash == oldHash {
					n++
				}
			}
			return n
		},
	})
	views := map[tui.ViewID]tui.View{
		tui.ViewJobs:   jobsView,
		tui.ViewConfig: cfgView,
	}

	var runner tui.TurnRunner
	if sess != nil {
		runner = tuiTurns{sess}
	}

	shell := tui.New(tui.Options{
		Runner:          runner,
		Events:          bridge,
		Broker:          broker,
		ApprovalSources: []tui.ApprovalSource{jobsView},
		Status:          status,
		InitialNotices:  notices,
		Views:           views,
		Theme:           &theme,
		Plain:           plain,
		TurnContext:     ctx,
		FormatError:     func(err error) string { return turnError(err, o.maxSteps).Error() },
		OnTurnEnd: func() []string {
			mu.Lock()
			s := sess
			mu.Unlock()
			if s == nil {
				return nil
			}
			return s.collectAuditFailures()
		},
		StartupBlock: block,
		ConfigHash:   cfgHash,
		OnConfigReady: func(newCfg *config.Config) (tui.SessionReady, error) {
			mu.Lock()
			if closing {
				mu.Unlock()
				return tui.SessionReady{}, errTUIClosing
			}
			building.Add(1)
			mu.Unlock()
			defer building.Done()
			next, nextStatus, err := openTUISessionForConfig(buildCtx, newCfg, o, bridge, broker)
			if err != nil {
				return tui.SessionReady{}, err
			}
			var (
				nextSched    *scheduler.Store
				nextSchedErr error
				nextRec      *recovery.Engine
				nextConf     bool
				nextNote     string
				backend      tui.JobsBackend
			)
			if next.store != nil {
				nextSched, nextSchedErr = scheduler.New(buildCtx, next.store, nil)
				nextRec, nextConf, nextNote = openTUIRecovery(buildCtx, newCfg, next.store, next.policy.Hash)
				backend = tui.NewStoreJobsBackend(tui.StoreJobsOptions{
					DB: next.store, Scheduler: nextSched, Recovery: nextRec, RecoveryConfigured: nextConf, RecoveryNote: nextNote,
					LoadPolicyAuth: loadAuth, BreakerLimits: tuiBreakerLimits(newCfg),
				})
			}
			mu.Lock()
			if closing {
				mu.Unlock()
				finish(next)
				return tui.SessionReady{}, errTUIClosing
			}
			spare[next] = true
			mu.Unlock()
			apply := func() func() {
				mu.Lock()
				delete(spare, next)
				old := sess
				sess = next
				if old != nil {
					spare[old] = true
				}
				if next.store != nil {
					sched, schedErr, recEng, recConf, recNote = nextSched, nextSchedErr, nextRec, nextConf, nextNote
				}
				mu.Unlock()
				if backend != nil {
					jobsView.SetBackend(backend, nextStatus.Target)
					jobsView.SetSchedulerError(nextSchedErr)
				}
				if old == nil {
					return nil
				}
				return func() { dispose(old) }
			}
			return tui.SessionReady{Runner: tuiTurns{next}, Status: nextStatus, Notices: next.notices, Apply: apply, Release: func() { dispose(next) }}, nil
		},
	})
	defer shell.Close()
	return runTUIProgram(shell, in, out)
}

var openTUIJobsStore = func(ctx context.Context) (*state.Store, *scheduler.Store, error) {
	dir, err := config.Dir()
	if err != nil {
		return nil, nil, err
	}
	dbPath := filepath.Join(dir, "state.db")
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	db, err := state.Open(dbPath)
	if err != nil {
		return nil, nil, err
	}
	sched, err := scheduler.New(ctx, db, nil)
	return db, sched, err
}

func tuiBreakerLimits(cfg *config.Config) scheduler.BreakerLimits {
	if cfg == nil {
		cfg = &config.Config{}
	}
	return schedulerLimits(cfg)
}

func openTUIRecovery(ctx context.Context, cfg *config.Config, db *state.Store, policyHash string) (*recovery.Engine, bool, string) {
	if cfg == nil || cfg.Recovery == nil {
		return nil, false, ""
	}
	if !recovery.Supported() {
		return nil, true, "Recovery is unavailable on this platform."
	}
	eng, err := recovery.New(ctx, db, cfg.Recovery.Options(policyHash))
	if err != nil {
		return nil, true, "Recovery unavailable: " + err.Error()
	}
	return eng, true, ""
}

var openTUISessionForConfig = func(ctx context.Context, cfg *config.Config, o tuiOptions, obs agent.Observer, broker approval.Broker) (*session, tui.StatusInfo, error) {
	s, err := openAgentSession(ctx, cfg, sessionOptions{
		workDir: o.workDir, promptDump: o.promptDump, maxSteps: o.maxSteps,
		observer: obs, broker: broker,
	})
	if err != nil {
		return nil, tui.StatusInfo{}, err
	}
	live := s.auth.Policy()
	status := tui.StatusInfo{
		WorkDir: s.workDir, AutoChanges: live.RunsAllowedChanges(),
		Target: s.target, Sandbox: s.sandbox, SandboxMode: s.mode,
		Taint: s.agent.Taint(), Profile: live.Profile, PolicyHash: live.Hash, Model: s.model,
	}
	if !s.sandbox.Available {
		s.notices = append(s.notices, sandboxUnavailableNotice(s.sandbox, s.mode, live))
	}
	return s, status, nil
}

type tuiTurns struct{ s *session }

func (t tuiTurns) Run(ctx context.Context, prompt string) (agent.TurnResult, error) {
	t.s.turns.Add(1)
	defer t.s.turns.Done()
	return t.s.agent.Run(ctx, prompt)
}

func (t tuiTurns) AllowBlocked(callID string) bool { return t.s.agent.AllowBlocked(callID) }

func (t tuiTurns) Taint() []approval.TaintSource { return t.s.agent.Taint() }

func sandboxUnavailableNotice(st sandbox.Status, mode config.SandboxMode, policy sp.EffectivePolicy) string {
	msg := "Sandbox unavailable (UNCONFINED)"
	if st.Reason != "" {
		msg += ": " + st.Reason
	}
	if mode == config.SandboxRequired {
		return msg + "; sandbox mode is required, so confined reads are refused"
	}
	if policy.AutoReview() {
		return msg + "; local reads run unconfined"
	}
	return msg + "; reads require approval"
}
