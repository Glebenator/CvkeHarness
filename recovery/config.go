package recovery

import "slices"

// Config is the operator-authored recovery: section of config.yaml. Model
// tool arguments can never widen roots or raise impact budgets. An empty
// root list disables file preparation and application. Zero budget fields
// select DefaultLimits.
type Config struct {
	Roots             []string         `yaml:"roots,omitempty"`
	MaxRepairAttempts int              `yaml:"max_repair_attempts,omitempty"`
	MaxFiles          int              `yaml:"max_files,omitempty"`
	MaxBytes          int64            `yaml:"max_bytes,omitempty"`
	MaxFileBytes      int64            `yaml:"max_file_bytes,omitempty"`
	MaxAgeSeconds     int64            `yaml:"max_age_seconds,omitempty"`
	MinFreeBytes      int64            `yaml:"min_free_bytes,omitempty"`
	Services          []NGINXService   `yaml:"services,omitempty"`
	Snapshots         []SnapshotTarget `yaml:"snapshots,omitempty"`
	SSHServices       []SSHService     `yaml:"ssh_services,omitempty"`
	Fleet             FleetConfig      `yaml:"fleet,omitempty"`
}

// Clone returns a deep copy.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	out := *c
	out.Roots = slices.Clone(c.Roots)
	out.Services = slices.Clone(c.Services)
	out.Snapshots = slices.Clone(c.Snapshots)
	out.SSHServices = slices.Clone(c.SSHServices)
	out.Fleet.Hosts = slices.Clone(c.Fleet.Hosts)
	return &out
}

// Options builds engine options from c (nil means no recovery section) and
// the effective policy hash every plan is bound to.
func (c *Config) Options(policyHash string) Options {
	l := DefaultLimits()
	opts := Options{Policy: policyHash, Limits: l}
	if c == nil {
		return opts
	}
	set := func(dst *int64, v int64) {
		if v != 0 {
			*dst = v
		}
	}
	if c.MaxRepairAttempts != 0 {
		l.MaxRepairAttempts = c.MaxRepairAttempts
	}
	if c.MaxFiles != 0 {
		l.MaxFiles = c.MaxFiles
	}
	set(&l.MaxBytes, c.MaxBytes)
	set(&l.MaxFileBytes, c.MaxFileBytes)
	set(&l.MaxAgeSeconds, c.MaxAgeSeconds)
	set(&l.MinFreeBytes, c.MinFreeBytes)
	opts.Limits = l
	opts.Roots = slices.Clone(c.Roots)
	opts.Services = slices.Clone(c.Services)
	opts.Snapshots = slices.Clone(c.Snapshots)
	opts.SSHServices = slices.Clone(c.SSHServices)
	opts.Fleet = FleetConfig{Hosts: slices.Clone(c.Fleet.Hosts), Limits: c.Fleet.Limits}
	return opts
}
