package config

// SchedulerConfig bounds each probe job's LLM use per UTC clock hour.
type SchedulerConfig struct {
	ApprovalsPerRun    int `yaml:"approvals_per_run,omitempty"`
	ProbeRunsPerHour   int `yaml:"probe_runs_per_hour,omitempty"`
	ProbeTokensPerHour int `yaml:"probe_tokens_per_hour,omitempty"`
}

func (s SchedulerConfig) EffectiveProbeLimits() (runs, tokens int) {
	runs, tokens = s.ProbeRunsPerHour, s.ProbeTokensPerHour
	if runs == 0 {
		runs = 3
	}
	if tokens == 0 {
		tokens = 50_000
	}
	return runs, tokens
}
