package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/scheduler"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
	"github.com/spf13/cobra"
)

func addToolFlags(c *cobra.Command) {
	c.Flags().String("tools", "", "comma-separated tool allowlist (empty to disable tools)")
	c.Flags().Bool("allow-mutations", false, "allow pinning tools outside the local read-only set (all registered tools if --tools is omitted)")
}

func selectRegistry(reg *tools.Registry, names []string) (*tools.Registry, error) {
	selected := tools.NewRegistry()
	for _, name := range names {
		t, ok := reg.Get(name)
		if !ok {
			return nil, fmt.Errorf("tool %q is unavailable in the registry", safeLine(name))
		}
		if err := selected.Register(t); err != nil {
			return nil, err
		}
	}
	return selected, nil
}

// jobRegistry builds the unattended tool registry a job's pins select from.
func jobRegistry(c *cobra.Command, db *state.Store, cfg *config.Config, auth authority.Authority) (*tools.Registry, error) {
	home, err := osroot.Home()
	if err != nil {
		return nil, err
	}
	workDir, err := resolveWorkDir("", protected.New(home))
	if err != nil {
		return nil, err
	}
	sess := &session{}
	reg, _, _, err := sess.buildRegistry(c.Context(), db, cfg, auth, newSandboxRunner(), home, workDir, sessionHost, true)
	return reg, err
}

// mutatingPins lists the pinned tools outside the local read-only set,
// including names no longer registered (which cannot be shown to be
// read-only). A job may have been pinned before a tool left that set.
func mutatingPins(reg *tools.Registry, pinned []string) []string {
	readOnly := map[string]bool{}
	for _, tool := range reg.Tools() {
		readOnly[tool.Name()] = tools.IsLocalReadOnly(tool)
	}
	var out []string
	for _, name := range pinned {
		if !readOnly[name] {
			out = append(out, name)
		}
	}
	return out
}

func jobToolPins(c *cobra.Command, db *state.Store, cfg *config.Config, auth authority.Authority, previous []string) ([]string, error) {
	allowMutations, _ := c.Flags().GetBool("allow-mutations")
	explicit := c.Flags().Changed("tools")
	reg, err := jobRegistry(c, db, cfg, auth)
	if err != nil {
		return nil, err
	}
	switch {
	case explicit:
		raw, _ := c.Flags().GetString("tools")
		previous = []string{}
		if raw != "" {
			for _, name := range strings.Split(raw, ",") {
				previous = append(previous, strings.TrimSpace(name))
			}
			slices.Sort(previous)
			previous = slices.Compact(previous)
		}
	case allowMutations:
		return reg.Names(), nil
	case previous == nil:
		names := []string{}
		for _, tool := range reg.Tools() {
			if tools.IsLocalReadOnly(tool) {
				names = append(names, tool.Name())
			}
		}
		return names, nil
	}
	selected, err := selectRegistry(reg, previous)
	if err != nil {
		return nil, err
	}
	if explicit && !allowMutations {
		for _, tool := range selected.Tools() {
			if !tools.IsLocalReadOnly(tool) {
				return nil, usageError("tool %q requires --allow-mutations because it is outside the local read-only set", safeLine(tool.Name()))
			}
		}
	}
	return previous, nil
}

func repinJob(c *cobra.Command, args []string) error {
	defer resetFlags(c.Flags())
	if !isTerminal(c.InOrStdin()) {
		return usageError("open a terminal to review and repin the job")
	}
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
	job, err := store.Get(ctx, args[0])
	if err != nil {
		return err
	}
	status, err := job.CheckPins(ctx, auth)
	if err != nil {
		return err
	}
	oldNames, _ := job.PinnedTools()
	previous := oldNames
	if status == scheduler.PinsIntegrityFailed {
		previous = nil
	}
	names, err := jobToolPins(c, db, cfg, auth, previous)
	if err != nil {
		return err
	}
	probe, replace, err := readProbeFlags(c, schedulerLimits(cfg), true)
	if err != nil {
		return err
	}
	if !replace && job.ProbeSpec != nil && status == scheduler.PinsIntegrityFailed {
		return usageError("probe integrity check failed; supply a replacement --probe or remove it with --probe '[]'")
	}
	out := c.OutOrStdout()
	fmt.Fprintf(out, "Job %s (%s)\nSchedule: %s\nPrompt: %q\n", safeLine(job.ID), status, safeLine(job.Schedule), safeText(job.Prompt))
	fmt.Fprintf(out, "Prompt digest: %s -> %s\n", pinValue(job.PromptDigest), job.CurrentPromptDigest())
	fmt.Fprintf(out, "Policy hash: %s -> %s\n", pinValue(job.PinnedPolicyHash), auth.Policy().Hash)
	fmt.Fprintf(out, "Tools: %s -> %s\n", pinValue(job.ToolAllowlist), strings.Join(names, ", "))
	for _, n := range oldNames {
		if !slices.Contains(names, n) {
			fmt.Fprintln(out, "  -", safeLine(n))
		}
	}
	for _, n := range names {
		if !slices.Contains(oldNames, n) {
			fmt.Fprintln(out, "  +", n)
		}
	}
	if replace {
		replacement, err := json.Marshal(probe)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Probe: %s -> %s\n", pinValue(job.ProbeSpec), safeLine(string(replacement)))
	} else if job.ProbeSpec != nil {
		fmt.Fprintln(out, "Probe:", pinValue(job.ProbeSpec))
	}
	ok, err := confirmSchedulerChange(c, "job_repin", "Repin the displayed job definition", approval.Reversible)
	if err != nil || !ok {
		return err
	}
	latest, err := loadJobConfig()
	if err != nil {
		return err
	}
	policy, err := latest.EffectiveSecurity()
	if err != nil {
		return err
	}
	if policy.Hash != auth.Policy().Hash {
		return fmt.Errorf("effective policy changed during review; run jobs repin again")
	}
	if replace {
		if probe != nil {
			limits := schedulerLimits(latest)
			if probe.Limits.RunsPerHour > limits.RunsPerHour || probe.Limits.TokensPerHour > limits.TokensPerHour {
				return usageError("probe limits changed during review; run jobs repin again")
			}
		}
		err = store.RepinProbe(ctx, job, names, probe, auth)
	} else {
		err = store.Repin(ctx, job, names, auth)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Repinned job", safeLine(job.ID))
	if !job.Enabled || status == scheduler.PinsIntegrityFailed {
		fmt.Fprintln(out, "Job is paused. To enable it, run jobs resume", safeLine(job.ID))
	}
	return nil
}

func pinValue(v *string) string {
	if v == nil {
		return "(none)"
	}
	return safeLine(*v)
}

func currentPinStatus(ctx context.Context, cfg *config.Config, j scheduler.Job, db *state.Store) (scheduler.PinStatus, error) {
	auth, err := jobAuthority(ctx, db, cfg)
	if err != nil {
		return "", err
	}
	return j.CheckPins(ctx, auth)
}

// printMutatingPins warns when a job's pinned tools reach beyond the local
// read-only set, so an operator sees what the job may change unattended.
func printMutatingPins(c *cobra.Command, db *state.Store, cfg *config.Config, j scheduler.Job) error {
	pinned, err := j.PinnedTools()
	if err != nil {
		return nil // the pin status line already reports an unreadable pin
	}
	auth, err := jobAuthority(c.Context(), db, cfg)
	if err != nil {
		return err
	}
	reg, err := jobRegistry(c, db, cfg, auth)
	if err != nil {
		return err
	}
	if mutating := mutatingPins(reg, pinned); len(mutating) > 0 {
		names := make([]string, len(mutating))
		for i, n := range mutating {
			names[i] = safeLine(n)
		}
		fmt.Fprintf(c.OutOrStdout(), "Not read-only: %s (this job may change the system unattended; drop them with jobs repin --tools)\n", strings.Join(names, ", "))
	}
	return nil
}
