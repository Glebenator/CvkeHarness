package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/glebenator/cvkeharness/scheduler"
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
	if err := cfg.CheckReady(); err != nil {
		return fmt.Errorf("%w; check models and connections with cvkeharness doctor", err)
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
	runner, err := newDaemonRunner(db, store, dir, report)
	if err != nil {
		return err
	}
	err = store.Serve(ctx, runner, scheduler.WorkerOptions{Slots: slots, OnError: func(err error) {
		report(err.Error())
	}})
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func daemonStatus(c *cobra.Command, s *scheduler.Store, _ []string, asJSON bool) error {
	status, err := s.Status(c.Context())
	if err != nil {
		return err
	}
	if asJSON {
		return writeJobJSON(c, status)
	}
	out := c.OutOrStdout()
	fmt.Fprintf(out, "Active leases: %d   Ready to run: %d   Pending approval: %d\n",
		len(status.Owners), status.QueueDepth, status.PendingApprovals)
	if len(status.Owners) > 0 {
		t := jobTable(out, "OWNER", "JOB", "LAST HEARTBEAT", "LEASE EXPIRES")
		for _, o := range status.Owners {
			t.row(o.Token, o.JobID, jobTime(&o.Heartbeat), jobTime(&o.LeaseUntil))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}
	return printJobs(out, status.Jobs)
}
