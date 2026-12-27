// Displays active policy and records operator acknowledgment for the scheduler.

package cmd

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/tui"
	"github.com/glebenator/cvkeharness/scheduler"
	"github.com/glebenator/cvkeharness/state"
	"github.com/spf13/cobra"
)

func init() {
	policy := &cobra.Command{Use: "policy", Short: "Inspect and acknowledge the effective policy"}
	policy.AddCommand(
		&cobra.Command{Use: "show", Short: "Show the effective policy and acknowledgment", Args: cobra.NoArgs, RunE: showPolicy},
		&cobra.Command{Use: "ack", Short: "Acknowledge the effective policy", Args: cobra.NoArgs, RunE: ackPolicy},
	)
	rootCmd.AddCommand(policy)
}

func jobAuthority(ctx context.Context, db *state.Store, cfg *config.Config) (authority.Authority, error) {
	policy, err := cfg.EffectiveSecurity()
	if err != nil {
		return nil, err
	}
	return authority.New(ctx, db, authority.Options{Policy: policy, ResolveSecret: cfg.SecretResolver().ResolveSecret})
}

func showPolicy(c *cobra.Command, _ []string) error {
	return policyCommand(c, false)
}

func ackPolicy(c *cobra.Command, _ []string) error {
	if !isTerminal(c.InOrStdin()) {
		return usageError("open a terminal to acknowledge the policy")
	}
	return policyCommand(c, true)
}

func policyCommand(c *cobra.Command, review bool) error {
	ctx := c.Context()
	cfg, err := loadJobConfig()
	if err != nil {
		return err
	}
	db, store, err := openJobs(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	auth, err := jobAuthority(ctx, db, cfg)
	if err != nil {
		return err
	}
	ack, err := store.PolicyAck(ctx, auth)
	if err != nil && !errors.Is(err, scheduler.ErrPolicyAckIntegrity) {
		return err
	}
	hash := auth.Policy().Hash
	status := "not acknowledged"
	switch {
	case errors.Is(err, scheduler.ErrPolicyAckIntegrity):
		status = "integrity check failed"
	case ack.Hash == hash:
		status = "acknowledged"
	}
	out := c.OutOrStdout()
	profile := "Profile: " + string(auth.Policy().Profile)
	if n := auth.Policy().OverrideCount(); n > 0 {
		profile += fmt.Sprintf(" + %d %s", n, pluralize(n, "override", "overrides"))
	}
	fmt.Fprintln(out, safeText(profile))
	if auth.Policy().AutoReview() {
		fmt.Fprintln(out, "Changes: project work runs in a sandbox; a reviewer model decides the rest. Still asked: credentials, scheduled changes, and risky changes on a PROD target.")
		if !hasProjectSandbox(newSandboxRunner().Status()) {
			fmt.Fprintln(out, tui.NoProjectSandboxText)
		}
	} else if auth.Policy().RunsAllowedChanges() {
		fmt.Fprintln(out, "Allowed changes: run. Changes the policy allows run without asking, for disposable machines and labs only.")
		fmt.Fprintln(out, "  Still asked: tainted sessions, scheduled (cron) changes, changes that cannot be undone on a PROD target, critical system paths.")
	} else {
		fmt.Fprintln(out, "Allowed changes: ask. Every change needs a single-use approval.")
	}
	fmt.Fprintln(out, "Effective policy hash:", hash)
	fmt.Fprintln(out, "Acknowledgment:", status)
	if !review || status == "acknowledged" {
		return nil
	}
	old := ack.Hash
	if old == "" {
		old = "(none)"
	}
	fmt.Fprintf(out, "Policy hash: %s -> %s\n", safeLine(old), hash)
	ok, err := confirmSchedulerChange(c, "policy_ack", "Acknowledge the displayed effective policy", approval.Reversible)
	if err != nil || !ok {
		return err
	}
	latest, err := loadJobConfig()
	if err != nil {
		return err
	}
	current, err := latest.EffectiveSecurity()
	if err != nil {
		return err
	}
	if current.Hash != hash {
		return errors.New("effective policy changed during review; run policy ack again")
	}
	if err := store.AcknowledgePolicy(ctx, ack, auth); err != nil {
		return err
	}
	fmt.Fprintln(out, "Acknowledged. Job pins are unchanged. Repin each job listed below before it can run.")
	jobs, err := store.List(ctx)
	if err != nil {
		return err
	}
	for _, job := range jobs {
		status, err := job.CheckPins(ctx, auth)
		if err != nil {
			return err
		}
		if status != scheduler.PinsCurrent {
			fmt.Fprintf(out, "  %s %s (%s)\n", safeLine(job.ID), safeLine(job.Name), status)
		}
	}
	return nil
}

func confirmSchedulerChange(c *cobra.Command, action, summary string, rev approval.Reversibility) (bool, error) {
	in := c.InOrStdin()
	if !isTerminal(in) {
		return false, usageError("open a terminal to confirm this scheduler change")
	}
	req := approval.Request{
		Card: approval.EffectCard{Action: action, Summary: summary, Tier: approval.Tier1, Reversibility: rev,
			Target: approval.OperatorTarget()},
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	d, err := approval.NewCLIBroker(in, c.ErrOrStderr()).Decide(c.Context(), req)
	if err == nil && d.Outcome != approval.Approved {
		fmt.Fprintln(c.OutOrStdout(), "Change declined.")
	}
	return d.Outcome == approval.Approved, err
}

func appendPolicyNotice(ctx context.Context, sess *session, db *state.Store, auth authority.Authority) {
	store, err := scheduler.New(ctx, db, nil)
	if err == nil {
		var ack scheduler.PolicyAck
		ack, err = store.PolicyAck(ctx, auth)
		if err == nil && ack.Hash != "" && ack.Hash != auth.Policy().Hash {
			sess.notices = append(sess.notices, "Policy differs from the acknowledged policy. Review it with cvkeharness policy show.")
		}
	}
	if err != nil {
		sess.notices = append(sess.notices, "Cannot verify policy acknowledgment. Inspect it with cvkeharness policy show.")
	}
}
