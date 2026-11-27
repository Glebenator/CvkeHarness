package recovery

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the operator-authored recovery: section of config.yaml. Model
// tool arguments can never widen roots or raise impact budgets. An empty
// root list disables file preparation and application. Zero budget fields
// select DefaultLimits.
//
// The section is validated when it is decoded (UnmarshalYAML runs
// Validate), so a configuration the engine would refuse fails to load
// rather than at first use. Checks that need the host (that roots exist,
// fleet credentials inside the state directory) remain with recovery.New.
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

// ConfigError is a recovery: section that decodes but fails Validate. Line
// is the line of the section in the document. It unwraps to the validation
// error and to a *yaml.TypeError carrying that line, so loaders that only
// report YAML type errors still point at the section.
type ConfigError struct {
	Line int
	Err  error
}

func (e *ConfigError) Error() string {
	return fmt.Sprintf("line %d: recovery: %v", e.Line, e.Err)
}

func (e *ConfigError) Unwrap() []error {
	return []error{e.Err, &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: invalid recovery settings", e.Line)}}}
}

// UnmarshalYAML decodes the section with unknown fields refused (the
// caller's strictness does not reach a custom unmarshaler) and validates it.
func (c *Config) UnmarshalYAML(node *yaml.Node) error {
	type plain Config
	var p plain
	text, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(text))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return relocate(err, node)
	}
	cfg := Config(p)
	if err := cfg.Validate(); err != nil {
		return &ConfigError{Line: node.Line, Err: err}
	}
	*c = cfg
	return nil
}

// relocate rewrites the line numbers of a type error from the re-encoded
// section to the document: an unknown field is reported at the line of the
// first key with that name, anything else at the section.
func relocate(err error, node *yaml.Node) error {
	var typeErr *yaml.TypeError
	if !errors.As(err, &typeErr) {
		return err
	}
	out := &yaml.TypeError{}
	for _, msg := range typeErr.Errors {
		line := node.Line
		_, detail, _ := strings.Cut(msg, ": ")
		if field, ok := strings.CutPrefix(detail, "field "); ok {
			if name, _, ok := strings.Cut(field, " not found in type "); ok {
				if n := keyLine(node, name); n > 0 {
					line = n
				}
			}
		}
		out.Errors = append(out.Errors, "line "+strconv.Itoa(line)+": "+detail)
	}
	return out
}

func keyLine(n *yaml.Node, name string) int {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == name {
				return n.Content[i].Line
			}
		}
	}
	for _, child := range n.Content {
		if line := keyLine(child, name); line > 0 {
			return line
		}
	}
	return 0
}

// Validate checks the static settings: roots, budgets, NGINX services, SSH
// services, snapshot targets and fleet transports, with the same rules the
// engine applies. A nil section is valid (recovery disabled).
func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, root := range c.Roots {
		if !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.ContainsAny(root, "\x00\n\r") {
			return fmt.Errorf("roots: %q must be a clean absolute path", root)
		}
		if root == "/" {
			return fmt.Errorf("roots: whole-filesystem recovery root is prohibited")
		}
		if seen[root] {
			return fmt.Errorf("roots: %s is listed twice", root)
		}
		seen[root] = true
	}
	if err := c.Options("").Limits.validate(); err != nil {
		return err
	}
	names := map[string]bool{}
	for _, s := range c.Services {
		if names[s.Name] {
			return fmt.Errorf("services: names must be unique")
		}
		names[s.Name] = true
		if err := s.validate(); err != nil {
			return fmt.Errorf("services: %s: %w", s.Name, err)
		}
	}
	if len(c.SSHServices) > 16 {
		return fmt.Errorf("ssh_services: at most 16 managed SSH services may be configured")
	}
	names = map[string]bool{}
	for _, s := range c.SSHServices {
		if names[s.Name] {
			return fmt.Errorf("ssh_services: names must be unique")
		}
		names[s.Name] = true
		if err := s.validate(); err != nil {
			return fmt.Errorf("ssh_services: %s: %w", s.Name, err)
		}
	}
	names = map[string]bool{}
	for _, s := range c.Snapshots {
		if names[s.Name] {
			return fmt.Errorf("snapshots: names must be unique")
		}
		names[s.Name] = true
		if err := s.validate(); err != nil {
			return fmt.Errorf("snapshots: %s: %w", s.Name, err)
		}
	}
	if err := c.Fleet.validateStatic(); err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	return nil
}

// cloneServices deep-copies NGINX services, including their reference lists.
func cloneServices(in []NGINXService) []NGINXService {
	out := slices.Clone(in)
	for i := range out {
		out[i].CertificateDirectories = slices.Clone(in[i].CertificateDirectories)
		out[i].ContentDirectories = slices.Clone(in[i].ContentDirectories)
		out[i].LogDirectories = slices.Clone(in[i].LogDirectories)
		out[i].UpstreamSockets = slices.Clone(in[i].UpstreamSockets)
		out[i].TrustedOwners = slices.Clone(in[i].TrustedOwners)
	}
	return out
}

// Clone returns a deep copy.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	out := *c
	out.Roots = slices.Clone(c.Roots)
	out.Services = cloneServices(c.Services)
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
	opts.Services = cloneServices(c.Services)
	opts.Snapshots = slices.Clone(c.Snapshots)
	opts.SSHServices = slices.Clone(c.SSHServices)
	opts.Fleet = FleetConfig{Hosts: slices.Clone(c.Fleet.Hosts), Limits: c.Fleet.Limits}
	return opts
}
