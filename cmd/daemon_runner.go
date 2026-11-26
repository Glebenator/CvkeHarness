package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/scheduler"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

func newDaemonRunner(db *state.Store, store *scheduler.Store, dir string) (scheduler.Runner, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	set := protected.New(home)
	workDir, err := resolveWorkDir(dir, set)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, claim scheduler.Claim) (scheduler.Result, error) {
		cfg, err := loadJobConfig()
		if err != nil {
			return scheduler.Result{}, err
		}
		policy, err := cfg.EffectiveSecurity()
		if err != nil {
			return scheduler.Result{}, err
		}
		if err := cfg.CheckReady(); err != nil {
			return scheduler.Result{}, err
		}
		auth, err := authority.New(ctx, db, authority.Options{Policy: policy, ResolveSecret: cfg.SecretResolver().ResolveSecret})
		if err != nil {
			return scheduler.Result{}, err
		}
		broker, bound := store.NewBroker(claim, auth)
		bindings, err := cfg.BuildProviderBindings(ctx, providerFactory(bound))
		if err != nil {
			return scheduler.Result{}, err
		}
		reg, err := newRegistry(ctx, tools.DefaultsConfig{
			Config: cfg, Authority: bound, Sandbox: newSandboxRunner(), Unattended: true, Home: home, WorkDir: workDir, Host: sessionHost,
		})
		if err != nil {
			return scheduler.Result{}, err
		}
		a, err := agent.New(agent.Options{
			Model: bindings.Primary, Advisor: bindings.Fast, Registry: reg, Authority: bound, Broker: broker,
			ResumeApproval: broker.Resume, Host: sessionHost, WorkDir: workDir, Unattended: true,
			MaxOutputBytes: policy.Int(sp.SettingMaxOutputBytes), Protected: &set,
		})
		if err != nil {
			return scheduler.Result{}, fmt.Errorf("build scheduled session: %w", err)
		}
		defer a.Close()
		result, err := a.Run(ctx, claim.Job.Prompt)
		out := scheduler.Result{Summary: result.Text, Usage: scheduler.Usage{
			InputTokens: result.Usage.InputTokens, OutputTokens: result.Usage.OutputTokens,
			CachedInputTokens: result.Usage.CachedInputTokens, Steps: result.Steps, ToolCalls: result.ToolCalls,
		}}
		if errors.Is(err, agent.ErrApprovalDeferred) {
			// Completion publishes the staged card. If staging failed the
			// same sentinel records a queue failure instead.
			return out, scheduler.ErrApprovalQueue
		}
		if err != nil {
			return out, turnError(err, agent.DefaultMaxSteps)
		}
		return out, nil
	}, nil
}
