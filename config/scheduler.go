package config

// SchedulerConfig bounds each scheduled job's model usage.
type SchedulerConfig struct {
	ApprovalsPerRun  int `yaml:"approvals_per_run,omitempty"`
	ProbeRunsPerHour int `yaml:"probe_runs_per_hour,omitempty"`
	// TokensPerRun caps one run's model tokens (input+output); 0 uses
	// scheduler.DefaultTokensPerRun.
	TokensPerRun int `yaml:"tokens_per_run,omitempty"`
	// TokensPerHour caps each job's model tokens within a UTC hour,
	// probe-triggered or not.
	TokensPerHour int `yaml:"tokens_per_hour,omitempty"`
}

// EffectiveHourlyLimits fills the defaults: 3 probe-triggered runs and
// 300,000 tokens per job per UTC hour.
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
