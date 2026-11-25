package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/securitypolicy"
	"gopkg.in/yaml.v3"
)

// SchemaVersion is the current v2 configuration schema version.
const SchemaVersion = 2

const maxConfigFileBytes = 1 << 20 // 1 MiB

// SandboxMode controls how Tier A confinement degrades when the platform
// sandbox is unavailable (plan 2.2).
type SandboxMode string

const (
	// SandboxRequired refuses to execute Tier A commands if confinement is
	// unavailable. Default for unattended/scheduled daemon runs.
	SandboxRequired SandboxMode = "required"
	// SandboxPreferred uses Tier A confinement when available and degrades with
	// a persistent UNCONFINED badge otherwise. Default for interactive runs.
	SandboxPreferred SandboxMode = "preferred"
)

// Connection is one named LLM backend endpoint and credential reference.
type Connection struct {
	Name     string    `yaml:"name,omitempty"`
	Provider string    `yaml:"provider"`
	BaseURL  string    `yaml:"base_url,omitempty"`
	APIKey   SecretRef `yaml:"api_key,omitempty"`
	AuthFile SecretRef `yaml:"auth_file,omitempty"`
}

// DisplayName returns the connection's human label, falling back to its ID.
func (c Connection) DisplayName(id string) string {
	if s := strings.TrimSpace(c.Name); s != "" {
		return s
	}
	return id
}

// ModelBinding pairs a named Connection ID with a provider-native model ID.
type ModelBinding struct {
	Connection string `yaml:"connection,omitempty"`
	Model      string `yaml:"model,omitempty"`
}

// IsZero reports whether both Connection and Model are empty.
func (b ModelBinding) IsZero() bool {
	return strings.TrimSpace(b.Connection) == "" && strings.TrimSpace(b.Model) == ""
}

// ModelsConfig holds v2's two model bindings (plan 2.7):
//
//   - Primary runs the agent loop.
//   - Fast is the cheaper model also used as the approval Advisor. When Fast is
//     unset (zero value), ResolveModel(provider.Fast) falls back to Primary.
type ModelsConfig struct {
	Primary ModelBinding `yaml:"primary,omitempty"`
	Fast    ModelBinding `yaml:"fast,omitempty"`
}

// ToolsConfig holds operator-authored credentials for built-in tools.
type ToolsConfig struct {
	TavilyAPIKey SecretRef `yaml:"tavily_api_key,omitempty"`
}

// Config is the v2 operator configuration loaded strictly from
// ~/.cvkeharness/config.yaml.
type Config struct {
	Version        int                       `yaml:"version,omitempty"`
	Connections    map[string]Connection     `yaml:"connections,omitempty"`
	Models         ModelsConfig              `yaml:"models,omitempty"`
	Security       *securitypolicy.Selection `yaml:"security,omitempty"`
	Sandbox        SandboxMode               `yaml:"sandbox,omitempty"`
	EnvPassthrough []string                  `yaml:"env_passthrough,omitempty"`
	Tools          ToolsConfig               `yaml:"tools,omitempty"`

	sourcePath string
	policy     securitypolicy.EffectivePolicy
}

// ResolvedModel is one resolved model slot ready to construct a provider.Model.
type ResolvedModel struct {
	Slot         provider.Binding
	ConnectionID string
	Connection   Connection
	ModelID      string
	// Fallback is true when provider.Fast was unset and inherited provider.Primary.
	Fallback bool
}

// DefaultConfig returns a minimal, safe v2 configuration template.
func DefaultConfig() *Config {
	return &Config{
		Version:  SchemaVersion,
		Security: securitypolicy.DefaultSelection(),
		Sandbox:  SandboxPreferred,
	}
}

// Load reads, permission-checks, strictly decodes, and validates
// ~/.cvkeharness/config.yaml. It never reads configuration or .env files from
// the current working directory or repository.
func Load() (*Config, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	return LoadFromDir(dir)
}

// LoadFromDir reads and validates config.yaml from dir after verifying owner
// and permission requirements (0700 dir, 0600 file on Unix).
func LoadFromDir(dir string) (*Config, error) {
	path := PathIn(dir)
	if err := CheckDirPermissions(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("config directory %s does not exist; create it with mode 0700 or run setup", dir)
		}
		return nil, err
	}
	if err := CheckFilePermissions(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("config file %s not found; create %s (mode 0600) or migrate a v1 config with \"cvkeharness config migrate-secrets\"", path, path)
		}
		return nil, err
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config file %s: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read config file %s: %w", path, err)
	}
	if len(data) > maxConfigFileBytes {
		return nil, fmt.Errorf("config file %s exceeds %d byte limit", path, maxConfigFileBytes)
	}
	return DecodeStrict(data, path)
}

// DecodeStrict parses YAML bytes with unknown-field rejection and validates
// the resulting v2 Config. sourcePath is included in operator-facing errors.
func DecodeStrict(data []byte, sourcePath string) (*Config, error) {
	if sourcePath == "" {
		sourcePath = FileName
	}
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: config file is empty; define version, connections, models, and security", sourcePath)
		}
		return nil, formatDecodeError(sourcePath, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: multiple YAML documents are not allowed; keep a single configuration document", sourcePath)
	}

	cfg.sourcePath = sourcePath
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save validates and atomically writes c to ~/.cvkeharness/config.yaml with
// 0700 directory and 0600 file permissions.
func (c *Config) Save() error {
	dir, err := Dir()
	if err != nil {
		return err
	}
	return c.SaveToDir(dir)
}

// SaveToDir validates and atomically writes c to dir/config.yaml with 0700
// directory and 0600 file permissions.
func (c *Config) SaveToDir(dir string) error {
	if c == nil {
		return errors.New("configuration is required")
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		return err
	}
	if err := ensureSecureDir(dir); err != nil {
		return err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	path := PathIn(dir)
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return fmt.Errorf("write config %s: %w", path, err)
	}
	c.sourcePath = path
	return nil
}

// SourcePath returns the path this Config was loaded from or saved to, if any.
func (c *Config) SourcePath() string {
	if c == nil {
		return ""
	}
	return c.sourcePath
}

// Normalize canonicalizes non-semantic formatting in place without hiding
// invalid values (Validate still rejects unknown values).
func (c *Config) Normalize() {
	if c == nil {
		return
	}
	if c.Version == 0 {
		c.Version = SchemaVersion
	}
	c.Sandbox = SandboxMode(strings.ToLower(strings.TrimSpace(string(c.Sandbox))))
	for id, conn := range c.Connections {
		conn.Name = strings.TrimSpace(conn.Name)
		conn.Provider = strings.ToLower(strings.TrimSpace(conn.Provider))
		conn.BaseURL = strings.TrimSpace(conn.BaseURL)
		conn.APIKey = SecretRef(strings.TrimSpace(string(conn.APIKey)))
		conn.AuthFile = SecretRef(strings.TrimSpace(string(conn.AuthFile)))
		c.Connections[id] = conn
	}
	c.Models.Primary.Connection = strings.TrimSpace(c.Models.Primary.Connection)
	c.Models.Primary.Model = strings.TrimSpace(c.Models.Primary.Model)
	c.Models.Fast.Connection = strings.TrimSpace(c.Models.Fast.Connection)
	c.Models.Fast.Model = strings.TrimSpace(c.Models.Fast.Model)
	c.Tools.TavilyAPIKey = SecretRef(strings.TrimSpace(string(c.Tools.TavilyAPIKey)))

	if len(c.EnvPassthrough) > 0 {
		cleaned := make([]string, 0, len(c.EnvPassthrough))
		seen := make(map[string]struct{}, len(c.EnvPassthrough))
		for _, item := range c.EnvPassthrough {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			cleaned = append(cleaned, item)
		}
		c.EnvPassthrough = cleaned
	}
}

// Validate checks every section of c, resolves the effective security policy
// via securitypolicy.Resolve, validates all secret_ref fields, verifies model
// bindings, sandbox mode, and env_passthrough hygiene.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("configuration is required")
	}
	loc := c.errorLoc()

	if c.Version != 0 && c.Version != SchemaVersion {
		return fmt.Errorf("%s: version: unsupported config schema version %d (expected %d); run \"cvkeharness config migrate-secrets\" to upgrade a v1 config", loc, c.Version, SchemaVersion)
	}

	switch c.Sandbox {
	case "", SandboxRequired, SandboxPreferred:
	default:
		return fmt.Errorf("%s: sandbox: invalid value %q; must be \"required\" or \"preferred\"", loc, c.Sandbox)
	}

	// Validate security selection via securitypolicy.Resolve (handles v1->v2 migration notices).
	effective, err := securitypolicy.Resolve(c.Security)
	if err != nil {
		return fmt.Errorf("%s: security: %w", loc, err)
	}
	c.policy = effective

	// Validate connections in deterministic order.
	connIDs := make([]string, 0, len(c.Connections))
	for id := range c.Connections {
		connIDs = append(connIDs, id)
	}
	sort.Strings(connIDs)
	for _, id := range connIDs {
		if strings.TrimSpace(id) == "" || strings.ContainsAny(id, "/:\\ \t\n\r") {
			return fmt.Errorf("%s: connections.%q: connection ID must be non-empty and contain no spaces, slashes, or colons", loc, id)
		}
		if err := validateConnection(loc, id, c.Connections[id]); err != nil {
			return err
		}
	}

	// Validate tool secret_ref fields.
	if err := c.Tools.TavilyAPIKey.Validate(); err != nil {
		return fmt.Errorf("%s: tools.tavily_api_key: %w", loc, err)
	}

	// Validate model bindings when configured (a freshly initialized default
	// config may not have connections/models yet, but partial bindings are rejected).
	if len(c.Connections) > 0 || !c.Models.Primary.IsZero() || !c.Models.Fast.IsZero() {
		if err := c.validateModelBinding(loc, "models.primary", c.Models.Primary, true); err != nil {
			return err
		}
		if !c.Models.Fast.IsZero() {
			if err := c.validateModelBinding(loc, "models.fast", c.Models.Fast, false); err != nil {
				return err
			}
		}
	}

	// Validate env_passthrough against env:// secret vars and dangerous vars.
	if err := ValidateEnvPassthrough(c.EnvPassthrough, c.ReferencedEnvVars()); err != nil {
		return fmt.Errorf("%s: %w", loc, err)
	}

	return nil
}

// EffectiveSecurity resolves and returns the immutable security policy.
func (c *Config) EffectiveSecurity() (securitypolicy.EffectivePolicy, error) {
	if c == nil {
		return securitypolicy.EffectivePolicy{}, errors.New("configuration is required")
	}
	return securitypolicy.Resolve(c.Security)
}

// Policy returns the resolved securitypolicy.EffectivePolicy computed during
// Load or Validate.
func (c *Config) Policy() securitypolicy.EffectivePolicy {
	if c == nil {
		return securitypolicy.EffectivePolicy{}
	}
	if c.policy.Hash != "" {
		return c.policy
	}
	p, _ := securitypolicy.Resolve(c.Security)
	return p
}

// Deprecations returns security migration notices produced by
// securitypolicy.Resolve so callers can surface them to the operator.
func (c *Config) Deprecations() []securitypolicy.Deprecation {
	return c.Policy().Deprecations()
}

// EffectiveSandboxMode returns the active Tier A sandbox mode. When sandbox is
// unset in config.yaml, unattended (daemon/scheduled) runs default to
// SandboxRequired and interactive runs default to SandboxPreferred (plan 2.2).
func (c *Config) EffectiveSandboxMode(unattended bool) SandboxMode {
	if c != nil && c.Sandbox != "" {
		return c.Sandbox
	}
	if unattended {
		return SandboxRequired
	}
	return SandboxPreferred
}

// ReferencedEnvVars returns the sorted, deduplicated list of environment
// variable names referenced by any env:// secret_ref in c. The process layer
// must scrub every name in this list from child environments (plan 2.1/2.4).
func (c *Config) ReferencedEnvVars() []string {
	if c == nil {
		return nil
	}
	var names []string
	for _, ref := range c.allSecretRefs() {
		if v, ok := ref.EnvVar(); ok {
			names = append(names, v)
		}
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// ScrubEnvSet returns ReferencedEnvVars as a lookup set for fast child-env
// scrubbing.
func (c *Config) ScrubEnvSet() map[string]struct{} {
	vars := c.ReferencedEnvVars()
	out := make(map[string]struct{}, len(vars))
	for _, v := range vars {
		out[v] = struct{}{}
	}
	return out
}

// ResolveModel resolves provider.Primary or provider.Fast. When models.fast is
// unset, provider.Fast falls back to provider.Primary with Fallback set to true.
func (c *Config) ResolveModel(slot provider.Binding) (ResolvedModel, error) {
	if c == nil {
		return ResolvedModel{}, errors.New("configuration is required")
	}
	switch slot {
	case provider.Primary:
		return c.resolveSlot(provider.Primary, c.Models.Primary, false)
	case provider.Fast:
		if c.Models.Fast.IsZero() {
			return c.resolveSlot(provider.Fast, c.Models.Primary, true)
		}
		return c.resolveSlot(provider.Fast, c.Models.Fast, false)
	default:
		return ResolvedModel{}, fmt.Errorf("unknown model binding %q (expected %q or %q)", slot, provider.Primary, provider.Fast)
	}
}

func (c *Config) resolveSlot(slot provider.Binding, binding ModelBinding, fallback bool) (ResolvedModel, error) {
	if strings.TrimSpace(binding.Connection) == "" || strings.TrimSpace(binding.Model) == "" {
		return ResolvedModel{}, fmt.Errorf("%s: models.%s must specify both connection and model", c.errorLoc(), slot)
	}
	conn, ok := c.Connections[binding.Connection]
	if !ok {
		return ResolvedModel{}, fmt.Errorf("%s: models.%s references unknown connection %q; define it under connections:", c.errorLoc(), slot, binding.Connection)
	}
	return ResolvedModel{
		Slot:         slot,
		ConnectionID: binding.Connection,
		Connection:   conn,
		ModelID:      binding.Model,
		Fallback:     fallback,
	}, nil
}

// BuildProviderBindings constructs provider.Bindings for Primary and Fast using
// factory to instantiate each distinct connection once. When Fast falls back to
// Primary (or shares Primary's connection), the same provider.Provider instance
// is reused.
func (c *Config) BuildProviderBindings(
	ctx context.Context,
	factory func(ctx context.Context, connID string, conn Connection) (provider.Provider, error),
) (provider.Bindings, error) {
	if factory == nil {
		return provider.Bindings{}, errors.New("provider factory is required")
	}
	primaryRes, err := c.ResolveModel(provider.Primary)
	if err != nil {
		return provider.Bindings{}, err
	}
	fastRes, err := c.ResolveModel(provider.Fast)
	if err != nil {
		return provider.Bindings{}, err
	}

	built := make(map[string]provider.Provider, 2)
	getProvider := func(res ResolvedModel) (provider.Provider, error) {
		if p, ok := built[res.ConnectionID]; ok {
			return p, nil
		}
		p, err := factory(ctx, res.ConnectionID, res.Connection)
		if err != nil {
			return nil, fmt.Errorf("build provider for connection %q: %w", res.ConnectionID, err)
		}
		built[res.ConnectionID] = p
		return p, nil
	}

	primaryProv, err := getProvider(primaryRes)
	if err != nil {
		return provider.Bindings{}, err
	}
	fastProv, err := getProvider(fastRes)
	if err != nil {
		return provider.Bindings{}, err
	}
	return provider.Bindings{
		Primary: provider.Model{Provider: primaryProv, ID: primaryRes.ModelID},
		Fast:    provider.Model{Provider: fastProv, ID: fastRes.ModelID},
	}, nil
}

// Clone returns a deep copy of c.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	out := *c
	if c.Connections != nil {
		out.Connections = make(map[string]Connection, len(c.Connections))
		for id, conn := range c.Connections {
			out.Connections[id] = conn
		}
	}
	out.Security = c.Security.Clone()
	out.EnvPassthrough = slices.Clone(c.EnvPassthrough)
	return &out
}

// MaskedYAML returns a YAML representation of c safe to print to an operator:
// every SecretRef is rendered through SafeDisplay (never resolving secret
// values), and every field value passes through secrets.Mask so embedded URI
// credentials or registered literals are redacted without hiding valid
// secret_ref pointers.
func (c *Config) MaskedYAML() ([]byte, error) {
	if c == nil {
		return nil, errors.New("configuration is required")
	}
	view := c.Clone()
	for id, conn := range view.Connections {
		conn.Name = secrets.Mask(conn.Name)
		conn.BaseURL = secrets.Mask(conn.BaseURL)
		conn.APIKey = SecretRef(secrets.Mask(conn.APIKey.SafeDisplay()))
		conn.AuthFile = SecretRef(secrets.Mask(conn.AuthFile.SafeDisplay()))
		view.Connections[id] = conn
	}
	view.Tools.TavilyAPIKey = SecretRef(secrets.Mask(view.Tools.TavilyAPIKey.SafeDisplay()))
	for i, env := range view.EnvPassthrough {
		view.EnvPassthrough[i] = secrets.Mask(env)
	}
	return yaml.Marshal(view)
}

func (c *Config) allSecretRefs() []SecretRef {
	var refs []SecretRef
	for _, conn := range c.Connections {
		if !conn.APIKey.IsZero() {
			refs = append(refs, conn.APIKey)
		}
		if !conn.AuthFile.IsZero() {
			refs = append(refs, conn.AuthFile)
		}
	}
	if !c.Tools.TavilyAPIKey.IsZero() {
		refs = append(refs, c.Tools.TavilyAPIKey)
	}
	return refs
}

func (c *Config) errorLoc() string {
	if c.sourcePath != "" {
		return c.sourcePath
	}
	return FileName
}

func (c *Config) validateModelBinding(loc, field string, b ModelBinding, required bool) error {
	if b.IsZero() {
		if required {
			return fmt.Errorf("%s: %s: primary model binding is required (set connection and model)", loc, field)
		}
		return nil
	}
	if b.Connection == "" {
		return fmt.Errorf("%s: %s.connection: must name a connection defined under connections:", loc, field)
	}
	if b.Model == "" {
		return fmt.Errorf("%s: %s.model: must specify a provider-native model ID", loc, field)
	}
	if _, ok := c.Connections[b.Connection]; !ok {
		return fmt.Errorf("%s: %s.connection: unknown connection %q; add it under connections: or choose an existing connection", loc, field, b.Connection)
	}
	return nil
}

func supportedProvider(kind string) bool {
	switch kind {
	case "openrouter", "openai", "codex", "lmstudio":
		return true
	default:
		return false
	}
}

func validateConnection(loc, id string, conn Connection) error {
	prefix := fmt.Sprintf("%s: connections.%s", loc, id)
	if !supportedProvider(conn.Provider) {
		return fmt.Errorf("%s.provider: unsupported provider %q (supported: openrouter, openai, codex, lmstudio)", prefix, conn.Provider)
	}
	if conn.BaseURL != "" {
		u, err := url.Parse(conn.BaseURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return fmt.Errorf("%s.base_url: must be an http or https URL with a host and no embedded credentials", prefix)
		}
		if conn.Provider == "codex" {
			return fmt.Errorf("%s.base_url: codex does not support a custom base_url", prefix)
		}
	}
	if err := conn.APIKey.Validate(); err != nil {
		return fmt.Errorf("%s.api_key: %w", prefix, err)
	}
	if err := conn.AuthFile.Validate(); err != nil {
		return fmt.Errorf("%s.auth_file: %w", prefix, err)
	}
	if !conn.AuthFile.IsZero() && conn.Provider != "codex" {
		return fmt.Errorf("%s.auth_file: only codex connections support auth_file", prefix)
	}
	return nil
}

// v1FieldHints are fields that existed in v1 config.yaml and were removed or
// restructured in v2; mentioning them triggers an actionable migration hint.
var v1FieldHints = []string{
	"api_keys", "safety_mode", "safety_model", "default_model", "planning_model",
	"execution_model", "curation_model", "allowed_commands", "safety_judge",
	"safety_advisor", "classifier", "verifier", "planning", "execution", "curation",
	"capability_policy", "routing_enabled", "routing_mode", "memory_capture",
	"approved_models", "favorite_models", "provider", "base_url",
}

func formatDecodeError(sourcePath string, err error) error {
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) {
		msg := strings.Join(typeErr.Errors, "; ")
		hint := "remove unknown fields or check the field spelling"
		for _, f := range v1FieldHints {
			if strings.Contains(msg, "field "+f+" not found") {
				hint = `this looks like a v1 configuration; run "cvkeharness config migrate-secrets" to migrate it to v2`
				break
			}
		}
		return fmt.Errorf("%s: invalid YAML fields (%s); %s", sourcePath, msg, hint)
	}
	return fmt.Errorf("%s: parse YAML: %w", sourcePath, err)
}

func ensureSecureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("set 0700 permissions on %s: %w", dir, err)
	}
	return CheckDirPermissions(dir)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	if handle, err := os.Open(dir); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
	return nil
}
