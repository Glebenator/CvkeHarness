package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/scheduler"
	"github.com/glebenator/cvkeharness/state"
)

func init() {
	jobs := &cobra.Command{Use: "jobs", Short: "Manage scheduled jobs and their approvals"}
	add := &cobra.Command{Use: "add", Short: "Schedule an unattended prompt", Args: cobra.NoArgs, RunE: addJob}
	add.Long = `Schedule an unattended prompt. By default a job pins only tools that
declare every action a local read. Tools that can change state, contact the
network (including web tools), or lack a declaration require --allow-mutations.
Use --tools to select specific tools. Policy still applies to each tool call.

Scheduled runs always require the read sandbox. On macOS, launchctl cannot
run inside it, so service_inspect is refused in jobs there; check services
from an interactive run, or read service logs with log_inspect.

A --probe runs in the read sandbox with no network. --probe-network loopback
lets it connect to this machine only (for example curl http://127.0.0.1:8080/health);
it is pinned with the probe and macOS-only, since Linux's sandbox cannot
limit connections by address.`
	add.Flags().String("name", "", "job name")
	add.Flags().String("schedule", "", "every <duration> or at <RFC3339 time>")
	add.Flags().String("prompt", "", "prompt for each run")
	addToolFlags(add)
	addProbeFlags(add)
	repin := &cobra.Command{Use: "repin <id>", Short: "Review and replace a job's pins", Args: cobra.ExactArgs(1), RunE: repinJob}
	addToolFlags(repin)
	addProbeFlags(repin)
	jobs.AddCommand(add, repin,
		readJobsCommand("list", "List jobs with their next run and latest outcome", cobra.NoArgs, listJobs),
		readJobsCommand("show <id>", "Show a job's schedule, pins and most recent run", cobra.ExactArgs(1), showJob),
		readJobsCommand("runs [job-id]", "List up to 50 recent runs", cobra.MaximumNArgs(1), listJobRuns),
		readJobsCommand("approvals", "List pending operator approvals", cobra.NoArgs, listJobApprovals),
		jobToggle("pause", "Pause future claims", false),
		jobToggle("resume", "Allow workers to claim the job again", true),
		jobAction("remove", "Delete an idle job and its history", func(c *cobra.Command, _ *state.Store, s *scheduler.Store, id string) error {
			job, err := s.Get(c.Context(), id)
			if err == nil {
				err = s.Remove(c.Context(), id)
			}
			if err == nil {
				fmt.Fprintf(c.OutOrStdout(), "Removed %s and its run history.\n", safeLine(job.Name))
			}
			return err
		}),
		jobAction("run-now", "Queue a job for immediate execution by a worker", func(c *cobra.Command, db *state.Store, s *scheduler.Store, id string) error {
			cfg, err := loadJobConfig()
			if err != nil {
				return err
			}
			auth, err := jobAuthority(c.Context(), db, cfg)
			if err != nil {
				return err
			}
			runID, err := s.RunNowPinned(c.Context(), id, auth)
			if err == nil {
				fmt.Fprintln(c.OutOrStdout(), "Queued run", safeLine(runID))
			}
			return err
		}),
		approvalAction("approve", "Review a card and decide whether to approve once", false),
		approvalAction("reject", "Review and reject a queued action", true))
	rootCmd.AddCommand(jobs)
}

func openJobs(ctx context.Context) (*state.Store, *scheduler.Store, error) {
	dir, err := config.Dir()
	if err != nil {
		return nil, nil, err
	}
	db, err := state.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		return nil, nil, fmt.Errorf("open scheduler state: %w; run cvkeharness doctor", err)
	}
	s, err := scheduler.New(ctx, db, nil)
	if err != nil {
		db.Close()
		return nil, nil, fmt.Errorf("open scheduler schema: %w; check the state database and binary version", err)
	}
	return db, s, nil
}

func loadJobConfig() (*config.Config, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("%w; run cvkeharness config init or check the existing configuration with cvkeharness doctor", err)
	}
	return cfg, nil
}

func addJob(c *cobra.Command, _ []string) error {
	def := scheduler.Definitions{}
	def.Name, _ = c.Flags().GetString("name")
	def.Schedule, _ = c.Flags().GetString("schedule")
	def.Prompt, _ = c.Flags().GetString("prompt")
	defer resetFlags(c.Flags())
	cfg, err := loadJobConfig()
	if err != nil {
		return err
	}
	db, s, err := openJobs(c.Context())
	if err != nil {
		return err
	}
	defer db.Close()
	auth, err := jobAuthority(c.Context(), db, cfg)
	if err != nil {
		return err
	}
	names, err := jobToolPins(c, db, cfg, auth, nil)
	if err != nil {
		return err
	}
	probe, _, err := readProbeFlags(c, schedulerLimits(cfg), false)
	if err != nil {
		return err
	}
	job, err := s.CreatePinnedProbe(c.Context(), def, names, probe, auth)
	if err == nil {
		fmt.Fprintf(c.OutOrStdout(), "Added %s (%s). Next run %s.\n", safeLine(job.Name), safeLine(job.ID), jobTime(job.NextRunAt))
	}
	return err
}

func jobToggle(name, help string, enabled bool) *cobra.Command {
	return jobAction(name, help, func(c *cobra.Command, db *state.Store, s *scheduler.Store, id string) error {
		// Record MACs use the authority key independently of the policy.
		auth, err := jobAuthority(c.Context(), db, config.DefaultConfig())
		if err != nil {
			return err
		}
		job, err := s.Get(c.Context(), id)
		if err == nil {
			err = s.SetEnabled(c.Context(), id, enabled, auth)
		}
		if err != nil {
			return err
		}
		name, quoted := safeLine(job.Name), safeLine(job.ID)
		if enabled {
			fmt.Fprintf(c.OutOrStdout(), "Resumed %s. Pause it with \"cvkeharness jobs pause %s\".\n", name, quoted)
		} else {
			fmt.Fprintf(c.OutOrStdout(), "Paused %s. Resume with \"cvkeharness jobs resume %s\".\n", name, quoted)
		}
		return nil
	})
}

func jobAction(name, help string, run func(*cobra.Command, *state.Store, *scheduler.Store, string) error) *cobra.Command {
	return &cobra.Command{Use: name + " <id>", Short: help, Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			db, s, err := openJobs(c.Context())
			if err != nil {
				return err
			}
			defer db.Close()
			return run(c, db, s, args[0])
		}}
}

func readJobsCommand(use, help string, args cobra.PositionalArgs, read func(*cobra.Command, *state.Store, *scheduler.Store, []string, bool) error) *cobra.Command {
	c := &cobra.Command{Use: use, Short: help, Args: args, RunE: func(c *cobra.Command, args []string) error {
		asJSON, _ := c.Flags().GetBool("json")
		defer resetFlags(c.Flags())
		db, s, err := openJobs(c.Context())
		if err != nil {
			return err
		}
		defer db.Close()
		return read(c, db, s, args, asJSON)
	}}
	c.Flags().Bool("json", false, "output JSON")
	return c
}

func writeJobJSON(c *cobra.Command, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var data any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&data); err != nil {
		return err
	}
	encoder := json.NewEncoder(c.OutOrStdout())
	encoder.SetIndent("", "  ")
	return encoder.Encode(sanitizeJobJSON(data))
}

func sanitizeJobJSON(value any) any {
	switch v := value.(type) {
	case string:
		return safeLine(v)
	case []any:
		for i, item := range v {
			v[i] = sanitizeJobJSON(item)
		}
	case map[string]any:
		for key, item := range v {
			v[key] = sanitizeJobJSON(item)
		}
	}
	return value
}

type jobsTable struct{ *tabwriter.Writer }

func jobTable(out io.Writer, headers ...string) jobsTable {
	t := jobsTable{tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)}
	t.row(headers...)
	return t
}

func (t jobsTable) row(cells ...string) {
	for i, cell := range cells {
		if i > 0 {
			fmt.Fprint(t, "\t")
		}
		fmt.Fprint(t, safeLine(cell))
	}
	fmt.Fprintln(t)
}

func jobTime(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return safeLine(t.UTC().Format(time.RFC3339))
}

func listJobs(c *cobra.Command, db *state.Store, s *scheduler.Store, _ []string, asJSON bool) error {
	jobs, err := s.List(c.Context())
	if err != nil {
		return err
	}
	cfg, cfgErr := loadJobConfig()
	if len(jobs) > 0 && cfgErr == nil {
		auth, err := jobAuthority(c.Context(), db, cfg)
		if err != nil {
			return err
		}
		for i := range jobs {
			jobs[i].PinStatus, err = jobs[i].CheckPins(c.Context(), auth)
			if err != nil {
				return err
			}
		}
	}
	if asJSON {
		return writeJobJSON(c, jobs)
	}
	return printJobs(c.OutOrStdout(), jobs)
}

func printJobs(out io.Writer, jobs []scheduler.Job) error {
	if len(jobs) == 0 {
		_, err := fmt.Fprintln(out, "No jobs. Use cvkeharness jobs add to schedule one.")
		return err
	}
	t := jobTable(out, "ID", "NAME", "STATUS", "NEXT SLOT (UTC)", "LAST RUN")
	for _, j := range jobs {
		last := "-"
		if j.LastRun != nil {
			last = string(j.LastRun.Status)
			if j.LastRun.ErrorCode != "" {
				last += " (" + string(j.LastRun.ErrorCode) + ")"
			}
		}
		if j.State == string(scheduler.WaitingApproval) {
			last = "operator action needed (jobs approvals)"
		}
		status := j.State
		if j.PauseReason != scheduler.CodeNone {
			status += " (" + string(j.PauseReason) + "), run " + j.PauseFix
		}
		if j.PinStatus != "" && j.PinStatus != scheduler.PinsCurrent {
			status += " — " + string(j.PinStatus)
		}
		t.row(j.ID, j.Name, status, jobTime(j.NextRunAt), last)
	}
	return t.Flush()
}

func showJob(c *cobra.Command, db *state.Store, s *scheduler.Store, args []string, asJSON bool) error {
	j, err := s.Get(c.Context(), args[0])
	if err != nil {
		return err
	}
	cfg, err := loadJobConfig()
	if err != nil {
		return err
	}
	j.PinStatus, err = currentPinStatus(c.Context(), cfg, j, db)
	if err != nil {
		return err
	}
	if err := decorateJobBreaker(c.Context(), s, &j, schedulerLimits(cfg)); err != nil {
		return err
	}
	if asJSON {
		return writeJobJSON(c, j)
	}
	out := c.OutOrStdout()
	if err := printJobs(out, []scheduler.Job{j}); err != nil {
		return err
	}
	fmt.Fprintln(out, "Schedule:", safeLine(j.Schedule))
	fmt.Fprintln(out, "Prompt:", safeLine(j.Prompt))
	fmt.Fprintln(out, "Pins:", j.PinStatus)
	fmt.Fprintln(out, "Prompt digest:", pinValue(j.PromptDigest))
	fmt.Fprintln(out, "Policy hash:", pinValue(j.PinnedPolicyHash))
	fmt.Fprintln(out, "Tool allowlist:", pinValue(j.ToolAllowlist))
	if err := printMutatingPins(c, db, cfg, j); err != nil {
		return err
	}
	printJobProbe(c, j)
	if j.LastRun != nil {
		fmt.Fprintln(out, "Last run status:", j.LastRun.Status)
		fmt.Fprintln(out, "Last run summary:", safeLine(j.LastRun.Summary))
	}
	return nil
}

func listJobRuns(c *cobra.Command, _ *state.Store, s *scheduler.Store, args []string, asJSON bool) error {
	var id string
	if len(args) > 0 {
		id = args[0]
		if _, err := s.Get(c.Context(), id); err != nil {
			return err
		}
	}
	runs, err := s.Runs(c.Context(), id, 50)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJobJSON(c, runs)
	}
	out := c.OutOrStdout()
	if len(runs) == 0 {
		fmt.Fprintln(out, "No runs yet. Use jobs run-now or wait for the next scheduled slot.")
		return nil
	}
	t := jobTable(out, "RUN", "JOB", "STATUS", "START (UTC)", "END (UTC)", "DETAIL")
	for _, r := range runs {
		t.row(r.ID, r.JobID, string(r.Status), jobTime(r.StartedAt), jobTime(r.EndedAt), r.Summary)
	}
	return t.Flush()
}

func listJobApprovals(c *cobra.Command, _ *state.Store, s *scheduler.Store, _ []string, asJSON bool) error {
	pending, err := s.Pending(c.Context())
	if err != nil {
		return err
	}
	if asJSON {
		return writeJobJSON(c, pending)
	}
	out := c.OutOrStdout()
	if len(pending) == 0 {
		fmt.Fprintln(out, "No pending approvals.")
		return nil
	}
	t := jobTable(out, "APPROVAL", "JOB", "TIER", "EXPIRES (UTC)", "ACTION")
	for _, a := range pending {
		r := a.Request
		t.row(r.ID, a.JobName, fmt.Sprintf("Tier %d", approval.EffectiveTier(r.Card)), jobTime(&r.ExpiresAt), r.Card.Summary)
	}
	if err := t.Flush(); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Use jobs approve <id> or jobs reject <id> on a terminal.")
	return err
}

func approvalAction(name, help string, reject bool) *cobra.Command {
	return &cobra.Command{Use: name + " <id>", Short: help, Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, args []string) error {
		in := c.InOrStdin()
		if !isTerminal(in) {
			return usageError("open a terminal to review the card and decide this approval")
		}
		ctx := c.Context()
		db, s, err := openJobs(ctx)
		if err != nil {
			return err
		}
		defer db.Close()
		cfg, err := loadJobConfig()
		if err != nil {
			return err
		}
		policy, err := cfg.EffectiveSecurity()
		if err != nil {
			return err
		}
		auth, err := authority.New(ctx, db, authority.Options{Policy: policy})
		if err != nil {
			return err
		}
		review, err := s.Review(ctx, args[0], auth)
		if err != nil {
			return err
		}
		req := review.Request
		decision := approval.Decision{Outcome: approval.Rejected, Tier: approval.EffectiveTier(req.Card), Channel: "cli"}
		if reject || !time.Now().Before(req.ExpiresAt) {
			fmt.Fprint(c.ErrOrStderr(), approval.FormatCard(req, approval.FormatOptions{}))
		} else {
			decision, err = approval.NewCLIBroker(in, c.ErrOrStderr()).Decide(ctx, req)
			if err != nil {
				return err
			}
			if decision.Outcome == approval.Rejected && decision.Note != "" && decision.Note != "request expired" {
				return fmt.Errorf("request is still pending (%s); use jobs approvals to inspect it", safeLine(decision.Note))
			}
		}
		if decision.Outcome == approval.Approved {
			// Reload after the operator has had time to read the card.
			latest, err := loadJobConfig()
			if err != nil {
				return err
			}
			current, err := latest.EffectiveSecurity()
			if err != nil {
				return err
			}
			auth, err = authority.New(ctx, db, authority.Options{Policy: current})
			if err != nil {
				return err
			}
		}
		if err := s.Decide(ctx, review, decision, auth); err != nil {
			if errors.Is(err, scheduler.ErrPolicyChanged) || errors.Is(err, scheduler.ErrExpired) {
				return err
			}
			return fmt.Errorf("record decision: %w; check jobs approvals and jobs runs", err)
		}
		if decision.Outcome == approval.Approved {
			fmt.Fprintln(c.OutOrStdout(), "Approved this action once. The scheduler will restart the job from its prompt.")
		} else {
			fmt.Fprintln(c.OutOrStdout(), "Rejected. Run completed with refusals:", safeLine(review.RunID))
		}
		return nil
	}}
}
