// Parses job probe flags, runs scheduled probes, and displays probe health.

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/scheduler"
	"github.com/spf13/cobra"
)

var resolveProbeExecutable = proc.Resolve

func addProbeFlags(c *cobra.Command) {
	c.Flags().String("probe", "", "fixed probe argv as a JSON array (absolute executable path first; [] removes a probe on repin)")
	c.Flags().Duration("probe-timeout", 5*time.Second, "maximum probe duration")
	c.Flags().Int("probe-exit-code", 0, "expected probe exit code")
	c.Flags().String("probe-stdout", "", "RE2 pattern expected in probe stdout")
	c.Flags().Int("probe-runs-per-hour", 0, "hourly drift attempts (0 inherits scheduler.probe_runs_per_hour)")
	c.Flags().String("probe-network", "none", `probe network access: "none" or "loopback" (this machine only; macOS)`)
	c.Flags().Int("probe-tokens-per-hour", 0, "hourly model tokens for this probe job (0 inherits scheduler.tokens_per_hour)")
}

func schedulerLimits(cfg *config.Config) scheduler.BreakerLimits {
	runs, tokens := cfg.Scheduler.EffectiveHourlyLimits()
	return scheduler.BreakerLimits{RunsPerHour: runs, TokensPerHour: tokens, TokensPerRun: cfg.Scheduler.TokensPerRun}
}

func readProbeFlags(c *cobra.Command, global scheduler.BreakerLimits, repin bool) (*scheduler.ProbeSpec, bool, error) {
	f := c.Flags()
	set := f.Changed("probe")
	extra := f.Changed("probe-timeout") || f.Changed("probe-exit-code") || f.Changed("probe-stdout") ||
		f.Changed("probe-runs-per-hour") || f.Changed("probe-tokens-per-hour") || f.Changed("probe-network")
	if !set {
		if extra {
			return nil, false, usageError("probe settings require --probe")
		}
		return nil, false, nil
	}
	raw, _ := f.GetString("probe")
	var p scheduler.ProbeSpec
	if err := json.Unmarshal([]byte(raw), &p.Argv); err != nil || p.Argv == nil {
		return nil, false, usageError("--probe requires a JSON argv array")
	}
	if repin && !extra && len(p.Argv) == 0 {
		return nil, true, nil
	}
	p.Timeout, _ = f.GetDuration("probe-timeout")
	p.ExitCode, _ = f.GetInt("probe-exit-code")
	p.StdoutPattern, _ = f.GetString("probe-stdout")
	p.Limits.RunsPerHour, _ = f.GetInt("probe-runs-per-hour")
	p.Limits.TokensPerHour, _ = f.GetInt("probe-tokens-per-hour")
	switch network, _ := f.GetString("probe-network"); network {
	case "none":
	case scheduler.ProbeNetworkLoopback:
		if !sandbox.LoopbackSupported {
			return nil, false, usageError("--probe-network loopback is not available on %s: its sandbox cannot limit a probe to this machine (Landlock filters TCP by port, not address). Omit it to run the probe without network.", runtime.GOOS)
		}
		p.Network = network
	default:
		return nil, false, usageError(`--probe-network must be "none" or "loopback"`)
	}
	if err := p.Validate(); err != nil {
		return nil, false, usageError("%v", err)
	}
	if p.Limits.RunsPerHour > global.RunsPerHour || p.Limits.TokensPerHour > global.TokensPerHour {
		return nil, false, usageError("probe limits must be within the configured daemon caps")
	}
	exe, err := trustedProbePath(p.Argv[0])
	if err != nil {
		return nil, false, usageError("%v", err)
	}
	p.Argv[0] = exe
	if err := p.Validate(); err != nil {
		return nil, false, usageError("%v", err)
	}
	return &p, true, nil
}

func trustedProbePath(path string) (string, error) {
	resolved, err := resolveProbeExecutable(path)
	if err != nil || !resolved.SystemOwned || !filepath.IsAbs(resolved.RealPath) {
		return "", errors.New("probe executable must resolve to a trusted, system-owned absolute path")
	}
	for _, name := range []string{path, resolved.RealPath} {
		base := strings.ToLower(strings.TrimSuffix(filepath.Base(name), filepath.Ext(name)))
		if slices.Contains([]string{"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "cmd", "powershell", "pwsh"}, base) {
			return "", errors.New("probe executable must be a fixed-argv program")
		}
	}
	return resolved.RealPath, nil
}

type probeObservation struct {
	result             scheduler.ProbeResult
	output             string
	truncated          bool
	sandboxUnavailable bool
}

func runJobProbe(ctx context.Context, cfg *config.Config, p *scheduler.ProbeSpec, workDir string) probeObservation {
	runner := newSandboxRunner()
	if !runner.Status().Available {
		return probeObservation{sandboxUnavailable: true}
	}
	exe, err := trustedProbePath(p.Argv[0])
	if err != nil || exe != p.Argv[0] {
		return probeObservation{result: scheduler.ProbeResult{Health: scheduler.ProbeStartFailed}}
	}
	env, err := proc.Env(proc.TierA, proc.EnvOptions{Scrub: cfg.ReferencedEnvVars()})
	if err != nil {
		return probeObservation{result: scheduler.ProbeResult{Health: scheduler.ProbeStartFailed}}
	}
	defer env.Cleanup()
	prepared, err := runner.Prepare(ctx, sandbox.Spec{
		Tier: sandbox.TierA, Argv: slices.Clone(p.Argv), Dir: workDir, Env: env.Vars,
		ReadRoots: []string{workDir}, Local: true, Loopback: p.Network == scheduler.ProbeNetworkLoopback,
	})
	if prepared != nil && prepared.Cleanup != nil {
		defer prepared.Cleanup()
	}
	if err != nil || prepared == nil || prepared.Cmd == nil {
		return probeObservation{sandboxUnavailable: true}
	}
	res, err := proc.Run(ctx, proc.Options{Tier: proc.TierA, Timeout: p.Timeout,
		StdoutCap: scheduler.MaxProbeOutputBytes, StderrCap: scheduler.MaxProbeOutputBytes}, prepared.Cmd)
	if err != nil {
		return probeObservation{result: scheduler.ProbeResult{Health: scheduler.ProbeStartFailed}}
	}
	exit := res.ExitCode()
	if exit == sandbox.HelperFailedExit && strings.HasPrefix(string(res.Stderr), "cvkeharness sandbox:") {
		return probeObservation{sandboxUnavailable: true}
	}
	o := probeObservation{
		result:    scheduler.ProbeResult{Health: scheduler.ProbeHealthy, ExitCode: &exit},
		output:    fmt.Sprintf("stdout:\n%s\nstderr:\n%s", res.Stdout, res.Stderr),
		truncated: res.StdoutTruncated || res.StderrTruncated,
	}
	switch {
	case res.TimedOut:
		o.result.Health = scheduler.ProbeTimedOut
	case res.Stages[0].Err != nil || res.Stages[0].Cleanup != nil || res.Canceled:
		o.result.Health = scheduler.ProbeStartFailed
	case exit != p.ExitCode:
		o.result.Health = scheduler.ProbeExitMismatch
	case p.StdoutPattern == "":
	case res.StdoutTruncated:
		o.result.Health = scheduler.ProbeOutputTruncated
	default:
		re, err := regexp.Compile(p.StdoutPattern)
		if err != nil || !re.Match(res.Stdout) {
			o.result.Health = scheduler.ProbeRegexMismatch
		}
	}
	return o
}

func decorateJobBreaker(ctx context.Context, s *scheduler.Store, j *scheduler.Job, limits scheduler.BreakerLimits) error {
	if j.Probe == nil {
		return nil
	}
	b, err := s.ProbeBreaker(ctx, *j, limits)
	if err == nil {
		j.Breaker = &b
	}
	return err
}

func printJobProbe(c *cobra.Command, j scheduler.Job) {
	out := c.OutOrStdout()
	if j.Probe == nil {
		fmt.Fprintln(out, "Probe:", pinValue(j.ProbeSpec))
		return
	}
	argv := make([]string, len(j.Probe.Argv))
	for i, arg := range j.Probe.Argv {
		safe := safeLine(arg)
		if safe == "" || strings.ContainsAny(safe, " \t") {
			safe = fmt.Sprintf("%q", safe)
		}
		argv[i] = safe
	}
	network := "none"
	if j.Probe.Network == scheduler.ProbeNetworkLoopback {
		network = "loopback (this machine only)"
	}
	fmt.Fprintf(out, "Probe command %s · timeout %s · expected exit %d · network %s.\n",
		strings.Join(argv, " "), j.Probe.Timeout, j.Probe.ExitCode, network)
	if j.LastProbe != nil {
		fmt.Fprintf(out, "Last probe: %s at %s\n", j.LastProbe.Health.Summary(), jobTime(&j.LastProbe.At))
	}
	if b := j.Breaker; b != nil {
		fmt.Fprintf(out, "Breaker: %d/%d runs, %d/%d tokens this UTC hour", b.LLMRuns, b.Limits.RunsPerHour, b.Tokens, b.Limits.TokensPerHour)
		if b.OpenUntil != nil {
			fmt.Fprintf(out, " (open until %s)", jobTime(b.OpenUntil))
		}
		fmt.Fprintln(out)
	}
}
