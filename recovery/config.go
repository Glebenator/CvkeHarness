// Parses, validates, clones, and converts YAML recovery configuration into engine options.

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
