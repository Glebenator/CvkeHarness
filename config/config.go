package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/targetid"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/recovery"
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
	// unavailable. Required for all unattended runs.
	SandboxRequired SandboxMode = "required"
	// SandboxPreferred uses Tier A confinement when available and degrades with
	// per-command approval for unconfined reads otherwise. Default for interactive runs.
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

// TargetConfig pins the session to an operator-enrolled memory identity.
type TargetConfig struct {
	ID          string `yaml:"id"`
	Environment string `yaml:"environment"`
}

func (c *TargetConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: target must be a mapping", node.Line)}}
	}
	for i := 0; i < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
			return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: target fields must be strings", value.Line)}}
		}
		switch key.Value {
		case "id":
			c.ID = value.Value
		case "environment":
			c.Environment = value.Value
		default:
			return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: field %s not found in type config.TargetConfig", key.Line, displayKey(key.Value))}}
		}
	}
	return nil
}

// TaintConfig identifies content that mode bits alone cannot classify.
type TaintConfig struct {
	UntrustedRoots []string `yaml:"untrusted_roots,omitempty"`
}

// Config is the v2 operator configuration loaded strictly from config.yaml.
type Config struct {
	Version        int                       `yaml:"version"`
	Connections    map[string]Connection     `yaml:"connections,omitempty"`
	Models         ModelsConfig              `yaml:"models,omitempty"`
	Security       *securitypolicy.Selection `yaml:"security,omitempty"`
	Sandbox        SandboxMode               `yaml:"sandbox,omitempty"`
	EnvPassthrough []string                  `yaml:"env_passthrough,omitempty"`
	Scheduler      SchedulerConfig           `yaml:"scheduler,omitempty"`
	Notifications  NotificationsConfig       `yaml:"notifications,omitempty"`
	Tools          ToolsConfig               `yaml:"tools,omitempty"`
	// Recovery is the operator-authored recovery engine section (roots,
	// budgets, NGINX/SSH/snapshot adapters, fleet hosts). It is validated
	// when the recovery engine opens, so a mistake there never blocks run.
	Recovery *recovery.Config `yaml:"recovery,omitempty"`
	Target   *TargetConfig    `yaml:"target,omitempty"`
	Taint    TaintConfig      `yaml:"taint,omitempty"`

	sourcePath string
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

// DefaultConfig returns a minimal, safe v2 configuration template. Sandbox
// is left unset so interactive runs default to preferred. Unattended runs
// always require confinement.
func DefaultConfig() *Config {
	return &Config{
		Version:  SchemaVersion,
		Security: securitypolicy.DefaultSelection(),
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

// LoadFromDir reads and validates config.yaml from dir. On Unix every
// directory above dir must be owned by root or the current uid and not be
// group/other-writable, dir must be a real (non-symlink) owner-owned 0700
// directory, and config.yaml a real, single-link, owner-owned 0600 file. The
// checks are made on what is actually opened: the walk is
// descriptor-relative and the file's owner and mode come from fstat.
func LoadFromDir(dir string) (*Config, error) {
	td, err := openConfigDir(dir)
	if err != nil {
		return nil, err
	}
	defer td.Close()
	if err := checkPrivateDir("config directory", td.path, td.info); err != nil {
		return nil, err
	}
	f, fi, err := openConfigFile(td)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	path := filepath.Join(td.path, FileName)
	if err := checkConfigFileInfo(path, fi); err != nil {
		return nil, err
	}
	data, err := readCapped(f.File, maxConfigFileBytes, path)
	if err != nil {
		return nil, err
	}
	return DecodeStrict(data, path)
}

// ErrNoConfig is returned when the config directory or file is missing.
var ErrNoConfig error = missingConfigError{}

type missingConfigError struct{}

func (missingConfigError) Error() string {
	return "No configuration found. Run cvkeharness config init, then set a connection and a primary model."
}

func (missingConfigError) Unwrap() error { return fs.ErrNotExist }

// openConfigDir opens dir after the ancestor walk, without judging dir's own
// mode (Load requires 0700, and the save path tightens it).
func openConfigDir(dir string) (*trustedDir, error) {
	td, err := openTrustedDir(dir)
	if err == nil {
		return td, nil
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ErrNoConfig
	case errors.Is(err, safefs.ErrSymlink):
		return nil, fmt.Errorf("config directory %s must be a real directory, not a symlink; replace it with a real directory owned by you (mode 0700): %w", dir, err)
	default:
		return nil, fmt.Errorf("config directory %s cannot be trusted: %w", dir, err)
	}
}

// openConfigFile opens config.yaml inside td without following a symlink
// and returns the descriptor's fstat.
func openConfigFile(td *trustedDir) (*safefs.File, fs.FileInfo, error) {
	path := filepath.Join(td.path, FileName)
	f, err := td.OpenFile(FileName)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil, nil, ErrNoConfig
		case errors.Is(err, safefs.ErrSymlink):
			return nil, nil, fmt.Errorf("config file %s must be a regular file, not a symlink; replace it with a real file owned by you (mode 0600)", path)
		default:
			return nil, nil, describeOpenError("config file", path, err)
		}
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("config file %s: %w", path, err)
	}
	return f, fi, nil
}

func readCapped(r io.Reader, limit int, path string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%s exceeds the %d KiB size limit", path, limit>>10)
	}
	return data, nil
}

// DecodeStrict parses YAML bytes with unknown-field rejection and validates
// the resulting v2 Config. sourcePath is included in operator-facing errors.
func DecodeStrict(data []byte, sourcePath string) (*Config, error) {
	if sourcePath == "" {
		sourcePath = FileName
	}
	doc, err := parseConfigDocument(data, sourcePath)
	if err != nil {
		return nil, err
	}
	if err := checkTopLevelFields(doc, sourcePath); err != nil {
		return nil, err
	}
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, formatDecodeError(sourcePath, err)
	}

	cfg.sourcePath = sourcePath
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save validates and atomically writes c to ~/.cvkeharness/config.yaml (see
// SaveToDir).
func (c *Config) Save() error {
	dir, err := Dir()
	if err != nil {
		return err
	}
	return c.SaveToDir(dir)
}

// SaveToDir validates and atomically writes c to dir/config.yaml. The
// ancestor walk and symlink refusal of LoadFromDir run first; only then is
// dir created (0700) or tightened to 0700 through a no-follow descriptor.
func (c *Config) SaveToDir(dir string) error {
	if c == nil {
		return errors.New("configuration is required")
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	path, err := saveConfigFile(dir, data, false)
	if err != nil {
		return err
	}
	c.sourcePath = path
	return nil
}

func saveConfigFile(dir string, data []byte, createOnly bool) (string, error) {
	td, err := openConfigDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err := createPrivateDir(dir); err != nil {
			return "", err
		}
		td, err = openConfigDir(dir)
	}
	if err != nil {
		return "", err
	}
	defer td.Close()
	if err := checkOwner("config directory", td.path, td.info); err != nil {
		return "", err
	}
	path := filepath.Join(td.path, FileName)
	switch fi, err := td.Lstat(FileName); {
	case err == nil && createOnly:
		return "", fmt.Errorf("config file %s already exists", path)
	case err == nil && fi.Mode()&fs.ModeSymlink != 0:
		return "", fmt.Errorf("config file %s is a symlink; remove it and save again so the config is a real file you own", path)
	case err == nil && !fi.Mode().IsRegular():
		return "", fmt.Errorf("config file %s is not a regular file; move it aside and save again", path)
	case err == nil:
		if err := checkOwner("config file", path, fi); err != nil {
			return "", err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("inspect config file %s: %w", path, err)
	}
	if ownershipChecks && td.info.Mode().Perm() != 0o700 {
		if err := chmodVerifiedDir(td.path, td.info, 0o700); err != nil {
			return "", fmt.Errorf("secure config directory %s: %w", td.path, err)
		}
	}
	if err := writeFileAtomic(path, data, createOnly); err != nil {
		if createOnly && errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("config file %s already exists", path)
		}
		return "", fmt.Errorf("write config %s: %w", path, err)
	}
	return path, nil
}

// createPrivateDir creates dir with mode 0700 inside its verified parent.
func createPrivateDir(dir string) error {
	parent, err := openTrustedDir(filepath.Dir(filepath.Clean(dir)))
	if err != nil {
		return describeOpenError("directory", filepath.Dir(dir), err)
	}
	defer parent.Close()
	if ownershipChecks && !coveredByTrustedRoot(parent.path) {
		if err := checkAncestorDir(parent.path, parent.info); err != nil {
			return err
		}
	}
	target := parent.ChildPath(filepath.Base(dir))
	if err := os.Mkdir(target, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create directory %s: %w", target, err)
	}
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

	if c.Version != SchemaVersion {
		return fmt.Errorf("%s: version: unsupported config schema version %d (expected %d)", loc, c.Version, SchemaVersion)
	}

	switch c.Sandbox {
	case "", SandboxRequired, SandboxPreferred:
	default:
		return fmt.Errorf("%s: sandbox: invalid value %q; must be \"required\" or \"preferred\"", loc, c.Sandbox)
	}

	if _, err := securitypolicy.Resolve(c.Security); err != nil {
		return fmt.Errorf("%s: security: %w", loc, err)
	}

	if _, err := c.untrustedRoots(); err != nil {
		return err
	}

	if c.Target != nil {
		if !targetid.ValidID(c.Target.ID) || secrets.Mask(c.Target.ID) != c.Target.ID {
			return fmt.Errorf("%s: target.id must be a non-secret identifier of up to 64 characters", loc)
		}
		if !targetid.ValidEnvironment(c.Target.Environment) || secrets.Mask(c.Target.Environment) != c.Target.Environment {
			return fmt.Errorf("%s: target.environment must be a non-secret lowercase environment label of up to 32 characters", loc)
		}
	}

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

	if c.Scheduler.TokensPerRun != 0 && c.Scheduler.TokensPerRun < 256 {
		return errors.New("scheduler.tokens_per_run must be at least 256 when set")
	}
	if c.Scheduler.ApprovalsPerRun < 0 {
		return errors.New("scheduler.approvals_per_run must be non-negative")
	}
	if c.Scheduler.ProbeRunsPerHour < 0 || c.Scheduler.ProbeTokensPerHour < 0 {
		return fmt.Errorf("%s: scheduler probe limits must be positive when set", loc)
	}
	if w := c.Notifications.Webhook; w != nil {
		if err := w.validate(); err != nil {
			return fmt.Errorf("%s: notifications.webhook: %w", loc, err)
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

	// env_passthrough: internal/proc is the single authority (plan 2.1).
	if _, err := proc.ValidatePassthrough(c.EnvPassthrough, c.ReferencedEnvVars()); err != nil {
		return &passthroughError{loc: loc, err: err}
	}

	return nil
}

// passthroughError reports every rejected env_passthrough name on one line
// and keeps proc.ErrPassthroughDenied in the chain.
type passthroughError struct {
	loc string
	err error
}

func (e *passthroughError) Error() string {
	reasons := strings.ReplaceAll(e.err.Error(), "\n", "; ")
	reasons = strings.ReplaceAll(reasons, proc.ErrPassthroughDenied.Error()+": ", "")
	return fmt.Sprintf("%s: env_passthrough: not allowed: %s; remove these entries from env_passthrough", e.loc, reasons)
}

func (e *passthroughError) Unwrap() error { return e.err }

// EnvPassthroughWarnings lists env_passthrough entries that are allowed for
// Tier B but deserve the operator's attention (proxy variables and daemon
// selectors such as DOCKER_HOST or SSH_AUTH_SOCK), as "NAME: reason", so
// doctor and the UI can show them. It is empty for an invalid passthrough
// list, which Validate rejects.
func (c *Config) EnvPassthroughWarnings() []string {
	if c == nil {
		return nil
	}
	warnings, err := proc.ValidatePassthrough(c.EnvPassthrough, c.ReferencedEnvVars())
	if err != nil {
		return nil
	}
	return warnings
}

// EffectiveSecurity resolves the current Security selection into the
// immutable policy. It is the one accessor: it re-resolves on every call, so
// it always reflects the current c.Security selection.
func (c *Config) EffectiveSecurity() (securitypolicy.EffectivePolicy, error) {
	if c == nil {
		return securitypolicy.EffectivePolicy{}, errors.New("configuration is required")
	}
	policy, err := securitypolicy.Resolve(c.Security)
	if err != nil {
		return policy, err
	}
	roots, err := c.untrustedRoots()
	if err != nil {
		return securitypolicy.EffectivePolicy{}, err
	}
	return policy.WithUntrustedRoots(roots), nil
}

func (c *Config) untrustedRoots() ([]string, error) {
	roots := make([]string, 0, len(c.Taint.UntrustedRoots))
	for _, root := range c.Taint.UntrustedRoots {
		if !filepath.IsAbs(root) || strings.ContainsAny(root, "\x00\r\n") {
			return nil, fmt.Errorf("%s: taint.untrusted_roots must contain absolute filesystem paths", c.errorLoc())
		}
		roots = append(roots, filepath.Clean(root))
	}
	return roots, nil
}

// CheckReady validates the model bindings and credentials needed to start an
// agent. It checks secret references without resolving them.
func (c *Config) CheckReady() error {
	if c == nil {
		return errors.New("configuration is required")
	}
	if err := c.checkReadyBinding("models.primary", c.Models.Primary); err != nil {
		return err
	}
	if !c.Models.Fast.IsZero() {
		return c.checkReadyBinding("models.fast", c.Models.Fast)
	}
	return nil
}

func (c *Config) checkReadyBinding(field string, binding ModelBinding) error {
	loc := c.errorLoc()
	if err := c.validateModelBinding(loc, field, binding, true); err != nil {
		return err
	}
	conn := c.Connections[binding.Connection]
	prefix := fmt.Sprintf("%s: connections.%s", loc, binding.Connection)
	if conn.Provider == "codex" {
		return fmt.Errorf("%s.provider: codex is not supported in v2", prefix)
	}
	if err := validateConnection(loc, binding.Connection, conn); err != nil {
		return err
	}
	if conn.APIKey.IsZero() && !KeylessProvider(conn.Provider) {
		return fmt.Errorf("%s.api_key: set a secret_ref for this connection", prefix)
	}
	return nil
}

// KeylessProvider reports whether provider is a local server that runs
// without an API key (LM Studio); its connection may omit api_key.
func KeylessProvider(provider string) bool { return provider == "lmstudio" }

// EffectiveSandboxMode returns the active Tier A sandbox mode. Unattended
// runs always require confinement. Interactive runs default to preferred.
func (c *Config) EffectiveSandboxMode(unattended bool) SandboxMode {
	if unattended {
		return SandboxRequired
	}
	if c != nil && c.Sandbox != "" {
		return c.Sandbox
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
		if v, ok := ref.envVar(); ok {
			names = append(names, v)
		}
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	return slices.Compact(names)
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
	out.Recovery = c.Recovery.Clone()
	if c.Target != nil {
		target := *c.Target
		out.Target = &target
	}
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
	if w := c.Notifications.Webhook; w != nil && !w.SecretRef.IsZero() {
		refs = append(refs, w.SecretRef)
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
			return fmt.Errorf("%s: set %s.connection and %s.model, then rerun cvkeharness doctor", loc, field, field)
		}
		return nil
	}
	if strings.TrimSpace(b.Connection) == "" {
		return fmt.Errorf("%s: %s.connection: must name a connection defined under connections:", loc, field)
	}
	if strings.TrimSpace(b.Model) == "" {
		return fmt.Errorf("%s: %s.model: must specify a provider-native model ID", loc, field)
	}
	if _, ok := c.Connections[b.Connection]; !ok {
		return fmt.Errorf("%s: %s.connection: unknown connection %q; add it under connections: or choose an existing connection", loc, field, b.Connection)
	}
	return nil
}

func supportedProvider(kind string) bool {
	switch kind {
	case "openrouter", "openai", "codex", "lmstudio", "anthropic":
		return true
	default:
		return false
	}
}

func validateConnection(loc, id string, conn Connection) error {
	prefix := fmt.Sprintf("%s: connections.%s", loc, id)
	if !supportedProvider(conn.Provider) {
		return fmt.Errorf("%s.provider: unsupported provider %q (supported: openrouter, openai, codex, lmstudio, anthropic)", prefix, conn.Provider)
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

func writeFileAtomic(path string, data []byte, createOnly bool) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0o600); err != nil {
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
	if createOnly {
		// Publish the completed file without replacing an entry created by
		// another writer after the existence check.
		if err := os.Link(tmpPath, path); err != nil {
			return err
		}
		if err := os.Remove(tmpPath); err != nil {
			return err
		}
	} else if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	if handle, err := os.Open(dir); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
	return nil
}
