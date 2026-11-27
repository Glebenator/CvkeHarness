// Defines scheduler settings and computes effective hourly run and token limits.

package config

type SchedulerConfig struct {
	ApprovalsPerRun  int `yaml:"approvals_per_run,omitempty"`
	ProbeRunsPerHour int `yaml:"probe_runs_per_hour,omitempty"`
	TokensPerRun     int `yaml:"tokens_per_run,omitempty"`
	TokensPerHour    int `yaml:"tokens_per_hour,omitempty"`
}

func (s SchedulerConfig) EffectiveHourlyLimits() (probeRuns, tokens int) {
	probeRuns, tokens = s.ProbeRunsPerHour, s.TokensPerHour
	if probeRuns == 0 {
		probeRuns = 3
	}
	if tokens == 0 {
		tokens = 300_000
	}
	return probeRuns, tokens
}
