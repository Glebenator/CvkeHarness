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
	"github.com/glebenator/cvkeharness/state"
)

func newDaemonRunner(db *state.Store, store *scheduler.Store, dir string, notice func(string)) (scheduler.Runner, error) {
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
		auth, err := jobAuthority(ctx, db, cfg)
		if err != nil {
			return scheduler.Result{}, err
		}
		// Recheck the policy against the same config snapshot used to build
		// the session. The config can change after the pre-claim check.
		ack, err := store.PolicyAck(ctx, auth)
		if errors.Is(err, scheduler.ErrPolicyAckIntegrity) || (err == nil && ack.Hash != "" && ack.Hash != auth.Policy().Hash) {
			return scheduler.Result{}, scheduler.PinsPolicyChanged.Refusal()
		}
		if err != nil {
			return scheduler.Result{}, err
		}
		status, err := claim.Job.CheckPins(ctx, auth)
		if err != nil {
			return scheduler.Result{}, err
		}
		if err := status.Refusal(); err != nil {
			return scheduler.Result{}, err
		}
		names, err := claim.Job.PinnedTools()
		if err != nil {
			return scheduler.Result{}, err
		}
		s, err := openAgentSession(ctx, cfg, sessionOptions{
			store: db, workDir: workDir, unattended: true, pinnedTools: names,
			bindQueue: func(auth authority.Authority) (*scheduler.QueueBroker, authority.Authority) {
				return store.NewBroker(claim, auth)
			},
		})
		if err != nil {
			return scheduler.Result{}, fmt.Errorf("build scheduled session: %w", err)
		}
		defer s.close()
		if notice != nil {
			for _, msg := range s.notices {
				notice(msg)
			}
		}
		result, err := s.agent.Run(ctx, claim.Job.Prompt)
		if notice != nil {
			for _, msg := range s.collectAuditFailures() {
				notice(msg)
			}
		}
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
