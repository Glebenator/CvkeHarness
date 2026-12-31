// Runs the scheduler daemon, reports its status, and handles policy changes.

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/scheduler"
	"github.com/glebenator/cvkeharness/state"
)

func init() {
	daemon := &cobra.Command{Use: "daemon", Short: "Run and inspect scheduler workers"}
	run := &cobra.Command{Use: "run", Short: "Run the scheduler in the foreground", Args: cobra.NoArgs, RunE: runDaemon}
	run.Flags().Int("slots", 1, "maximum number of concurrent jobs")
	run.Flags().String("workdir", "", "working directory for scheduled tools (default: current directory)")
	daemon.AddCommand(run, readJobsCommand("status", "Show active owners, queued jobs and pending approvals", cobra.NoArgs, daemonStatus), newDaemonUnitCmd())
	rootCmd.AddCommand(daemon)
}

func runDaemon(c *cobra.Command, _ []string) error {
	slots, _ := c.Flags().GetInt("slots")
	dir, _ := c.Flags().GetString("workdir")
	defer resetFlags(c.Flags())
	if slots < 1 {
		return usageError("--slots must be positive")
	}

	ctx, stop := signal.NotifyContext(c.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err := loadJobConfig()
	if err != nil {
		return err
	}
	db, store, err := openJobs(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	errOut := c.ErrOrStderr()
	var output sync.Mutex
	report := func(msg string) {
		output.Lock()
		defer output.Unlock()
		fmt.Fprintln(errOut, "Scheduler:", safeLine(msg))
	}
	auth, err := jobAuthority(ctx, db, cfg)
	if err != nil {
		return err
	}
	ack, err := store.InitializePolicy(ctx, auth)
	if errors.Is(err, scheduler.ErrPolicyAckIntegrity) || (err == nil && ack.Hash != auth.Policy().Hash) {
		return firePolicyTripwire(ctx, cfg, auth, store, report)
	}
	if err != nil {
		return err
	}
	runner, err := newDaemonRunner(db, store, dir, report)
	if err != nil {
		return err
	}
	var tripped *config.Config
	beforeClaim := func(ctx context.Context) error {
		latest, err := loadJobConfig()
		if err != nil {
			return err
		}
		current, err := latest.EffectiveSecurity()
		if err != nil {
			return err
		}
		ack, err := store.PolicyAck(ctx, auth)
		if errors.Is(err, scheduler.ErrPolicyAckIntegrity) || (err == nil && ack.Hash != current.Hash) {
			tripped = latest
			return errTripwire
		}
		return err
	}
	notify, stopWebhook := newDaemonWebhook(cfg.Notifications.Webhook, auth, store, report).start(ctx)
	err = store.Serve(ctx, runner, scheduler.WorkerOptions{
		Slots: slots, OnError: func(err error) { report(err.Error()) },
		BeforeClaim: beforeClaim, Notify: notify, PinAuthority: auth,
	})
	stopWebhook()
	if tripped != nil {
		if latestAuth, err := jobAuthority(context.WithoutCancel(ctx), db, tripped); err == nil {
			auth = latestAuth
		}
		return firePolicyTripwire(ctx, tripped, auth, store, report)
	}
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

var errTripwire = errors.New(`Scheduler stopped because its policy needs review. Run "cvkeharness policy show", then "cvkeharness policy ack". Repin the jobs listed by "policy ack" before restarting the scheduler.`)

func firePolicyTripwire(ctx context.Context, cfg *config.Config, auth authority.Authority, store *scheduler.Store, report func(string)) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := auth.Audit(ctx, authority.AuditEvent{Kind: authority.AuditPolicyTripwire, Reason: "policy acknowledgment mismatch"}); err != nil {
		report("could not audit policy tripwire")
	}
	newDaemonWebhook(cfg.Notifications.Webhook, auth, store, report).deliver(ctx, scheduler.TripwireNotification(time.Now()))
	return &exitError{code: ExitPolicyTripwire, err: errTripwire}
}

func daemonStatus(c *cobra.Command, _ *state.Store, s *scheduler.Store, _ []string, asJSON bool) error {
	status, err := s.Status(c.Context())
	if err != nil {
		return err
	}
	if slices.ContainsFunc(status.Jobs, func(j scheduler.Job) bool { return j.Probe != nil }) {
		cfg, err := loadJobConfig()
		if err != nil {
			return err
		}
		limits := schedulerLimits(cfg)
		for i := range status.Jobs {
			if err := decorateJobBreaker(c.Context(), s, &status.Jobs[i], limits); err != nil {
				return err
			}
		}
	}
	if asJSON {
		return writeJobJSON(c, status)
	}
	out := c.OutOrStdout()
	if status.DaemonRunning() {
		for _, d := range status.Daemons {
			fmt.Fprintf(out, "Daemon: running on %s (pid %d) since %s   Last heartbeat: %s\n",
				safeLine(d.Host), d.PID, jobTime(&d.StartedAt), jobTime(&d.Heartbeat))
		}
	} else {
		fmt.Fprintln(out, "Daemon: not running. Start it with cvkeharness daemon run.")
	}
	fmt.Fprintf(out, "Active leases: %d   Ready to run: %d   Pending approval: %d\n",
		len(status.Owners), status.QueueDepth, status.PendingApprovals)
	if failure := status.WebhookFailure; failure != nil {
		fmt.Fprintf(out, "Webhook delivery failures: %d   Last failure: %s\n", failure.Count, jobTime(&failure.LastAt))
	}
	if len(status.Owners) > 0 {
		t := jobTable(out, "OWNER", "JOB", "LAST HEARTBEAT", "LEASE EXPIRES")
		for _, o := range status.Owners {
			t.row(o.Token, o.JobID, jobTime(&o.Heartbeat), jobTime(&o.LeaseUntil))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}
	if err := printJobs(out, status.Jobs); err != nil {
		return err
	}
	for _, job := range status.Jobs {
		if b := job.Breaker; b != nil && b.OpenUntil != nil {
			fmt.Fprintf(out, "Breaker open for %s until %s\n", safeLine(job.ID), jobTime(b.OpenUntil))
		}
	}
	return nil
}
