// Defines the config schema and loads, validates, resolves, and saves user settings.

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
	"github.com/glebenator/cvkeharness/internal/reviewpolicy"
	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/targetid"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/recovery"
	"github.com/glebenator/cvkeharness/securitypolicy"
	"gopkg.in/yaml.v3"
)

const SchemaVersion = 2

const maxConfigFileBytes = 1 << 20

type SandboxMode string

const (
	SandboxRequired  SandboxMode = "required"
	SandboxPreferred SandboxMode = "preferred"
)

type Connection struct {
	Name     string    `yaml:"name,omitempty"`
	Provider string    `yaml:"provider"`
	BaseURL  string    `yaml:"base_url,omitempty"`
	APIKey   SecretRef `yaml:"api_key,omitempty"`
}

type ModelBinding struct {
	Connection string `yaml:"connection,omitempty"`
	Model      string `yaml:"model,omitempty"`
}

func (b ModelBinding) IsZero() bool {
	return strings.TrimSpace(b.Connection) == "" && strings.TrimSpace(b.Model) == ""
}

type ModelsConfig struct {
	Primary  ModelBinding `yaml:"primary,omitempty"`
	Fast     ModelBinding `yaml:"fast,omitempty"`
	Reviewer ModelBinding `yaml:"reviewer,omitempty"`
}

type ToolsConfig struct {
	TavilyAPIKey SecretRef `yaml:"tavily_api_key,omitempty"`
}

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

type TaintConfig struct {
	UntrustedRoots []string `yaml:"untrusted_roots,omitempty"`
}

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
	Recovery       *recovery.Config          `yaml:"recovery,omitempty"`
	Target         *TargetConfig             `yaml:"target,omitempty"`
	Taint          TaintConfig               `yaml:"taint,omitempty"`

	sourcePath string
}

type ResolvedModel struct {
	Slot         provider.Binding
	ConnectionID string
	Connection   Connection
	ModelID      string
	Fallback     bool
}

func DefaultConfig() *Config {
	return &Config{
		Version:  SchemaVersion,
		Security: securitypolicy.DefaultSelection(),
	}
}

func Load() (*Config, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	return LoadFromDir(dir)
}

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

var ErrNoConfig error = missingConfigError{}

type missingConfigError struct{}

func (missingConfigError) Error() string {
	return "No configuration found. Run cvkeharness config init, then set a connection and a primary model."
}

func (missingConfigError) Unwrap() error { return fs.ErrNotExist }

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

func openConfigFile(td *trustedDir) (*safefs.File, fs.FileInfo, error) {
	path := filepath.Join(td.path, FileName)
	f, err := td.openFile(FileName)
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

func (c *Config) Save() error {
	dir, err := Dir()
	if err != nil {
		return err
	}
	return c.SaveToDir(dir)
}

func (c *Config) SaveToDir(dir string) error {
	_, err := c.saveToDir(dir)
	return err
}

func (c *Config) saveToDir(dir string) ([]byte, error) {
	if c == nil {
		return nil, errors.New("configuration is required")
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	path, err := saveConfigFile(dir, data, false)
	if err != nil {
		return nil, err
	}
	c.sourcePath = path
	return data, nil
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
	switch fi, err := td.lstat(FileName); {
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
	target, err := parent.childPath(filepath.Base(dir))
	if err != nil {
		return err
	}
	if err := os.Mkdir(target, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create directory %s: %w", target, err)
	}
	return nil
}

func (c *Config) SourcePath() string {
	if c == nil {
		return ""
	}
	return c.sourcePath
}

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
		c.Connections[id] = conn
	}
	c.Models.Primary.Connection = strings.TrimSpace(c.Models.Primary.Connection)
	c.Models.Primary.Model = strings.TrimSpace(c.Models.Primary.Model)
	c.Models.Fast.Connection = strings.TrimSpace(c.Models.Fast.Connection)
	c.Models.Fast.Model = strings.TrimSpace(c.Models.Fast.Model)
	c.Models.Reviewer.Connection = strings.TrimSpace(c.Models.Reviewer.Connection)
	c.Models.Reviewer.Model = strings.TrimSpace(c.Models.Reviewer.Model)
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
	if c.Scheduler.ProbeRunsPerHour < 0 || c.Scheduler.TokensPerHour < 0 {
		return fmt.Errorf("%s: scheduler hourly limits must be positive when set", loc)
	}
	if w := c.Notifications.Webhook; w != nil {
		if err := w.validate(); err != nil {
			return fmt.Errorf("%s: notifications.webhook: %w", loc, err)
		}
	}

	if err := c.Tools.TavilyAPIKey.Validate(); err != nil {
		return fmt.Errorf("%s: tools.tavily_api_key is invalid: %w", loc, err)
	}

	if len(c.Connections) > 0 || !c.Models.Primary.IsZero() || !c.Models.Fast.IsZero() || !c.Models.Reviewer.IsZero() {
		if err := c.validateModelBinding(loc, "models.primary", c.Models.Primary, true); err != nil {
			return err
		}
		if err := c.validateModelBinding(loc, "models.fast", c.Models.Fast, false); err != nil {
			return err
		}
		if err := c.validateModelBinding(loc, "models.reviewer", c.Models.Reviewer, false); err != nil {
			return err
		}
	}

	if _, err := proc.ValidatePassthrough(c.EnvPassthrough, c.ReferencedEnvVars()); err != nil {
		return &passthroughError{loc: loc, err: err}
	}

	return nil
}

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
	reviewer, _ := c.reviewerBinding()
	identity := reviewer.Connection + "/" + reviewer.Model + "/" + reviewpolicy.Version
	return policy.WithUntrustedRoots(roots).WithReviewer(identity), nil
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

func (c *Config) CheckReady() error {
	if c == nil {
		return errors.New("configuration is required")
	}
	if err := c.checkReadyBinding("models.primary", c.Models.Primary); err != nil {
		return err
	}
	if !c.Models.Fast.IsZero() {
		if err := c.checkReadyBinding("models.fast", c.Models.Fast); err != nil {
			return err
		}
	}
	if c.autoReview() && !c.Models.Reviewer.IsZero() {
		return c.checkReadyBinding("models.reviewer", c.Models.Reviewer)
	}
	return c.validateModelBinding(c.errorLoc(), "models.reviewer", c.Models.Reviewer, false)
}

func (c *Config) autoReview() bool {
	policy, err := securitypolicy.Resolve(c.Security)
	return err == nil && policy.AutoReview()
}

func (c *Config) checkReadyBinding(field string, binding ModelBinding) error {
	loc := c.errorLoc()
	if err := c.validateModelBinding(loc, field, binding, true); err != nil {
		return err
	}
	conn := c.Connections[binding.Connection]
	prefix := fmt.Sprintf("%s: connections.%s", loc, binding.Connection)
	if err := validateConnection(loc, binding.Connection, conn); err != nil {
		return err
	}
	if conn.Provider == ProviderCodex {
		return nil
	}
	if conn.APIKey.IsZero() && !KeylessProvider(conn.Provider) {
		user := "this connection"
		if field == "models.reviewer" {
			user = "the reviewer model's connection, or choose a profile other than auto"
		}
		return fmt.Errorf("%s.api_key: set a secret_ref for %s", prefix, user)
	}
	return nil
}

func KeylessProvider(provider string) bool { return provider == "lmstudio" || provider == "ollama" }

func (c *Config) EffectiveSandboxMode(unattended bool) SandboxMode {
	if unattended {
		return SandboxRequired
	}
	if c != nil && c.Sandbox != "" {
		return c.Sandbox
	}
	return SandboxPreferred
}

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
	case provider.Reviewer:
		binding, fallback := c.reviewerBinding()
		return c.resolveSlot(provider.Reviewer, binding, fallback)
	default:
		return ResolvedModel{}, fmt.Errorf("unknown model binding %q (expected %q, %q or %q)", slot, provider.Primary, provider.Fast, provider.Reviewer)
	}
}

func (c *Config) reviewerBinding() (binding ModelBinding, fallback bool) {
	switch {
	case !c.Models.Reviewer.IsZero():
		return c.Models.Reviewer, false
	case !c.Models.Fast.IsZero():
		return c.Models.Fast, true
	default:
		return c.Models.Primary, true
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

	built := make(map[string]provider.Provider, 3)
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
	bindings := provider.Bindings{
		Primary: provider.Model{Provider: primaryProv, ID: primaryRes.ModelID},
		Fast:    provider.Model{Provider: fastProv, ID: fastRes.ModelID},
	}
	if !c.autoReview() {
		return bindings, nil
	}
	reviewerRes, err := c.ResolveModel(provider.Reviewer)
	if err != nil {
		return provider.Bindings{}, err
	}
	reviewerProv, err := getProvider(reviewerRes)
	if err != nil {
		return provider.Bindings{}, fmt.Errorf("reviewer model: %w", err)
	}
	bindings.Reviewer = provider.Model{Provider: reviewerProv, ID: reviewerRes.ModelID}
	return bindings, nil
}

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

func (c *Config) MaskedYAML() ([]byte, error) {
	if c == nil {
		return nil, errors.New("configuration is required")
	}
	view := c.Clone()
	for id, conn := range view.Connections {
		conn.Name = secrets.Mask(conn.Name)
		conn.BaseURL = secrets.Mask(conn.BaseURL)
		conn.APIKey = SecretRef(secrets.Mask(conn.APIKey.SafeDisplay()))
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
	case "openrouter", "openai", "lmstudio", "ollama", "anthropic", ProviderCodex:
		return true
	default:
		return false
	}
}

func validateConnection(loc, id string, conn Connection) error {
	prefix := fmt.Sprintf("%s: connections.%s", loc, id)
	if !supportedProvider(conn.Provider) {
		return fmt.Errorf("%s.provider: unsupported provider %q (supported: openrouter, openai, lmstudio, ollama, anthropic, codex)", prefix, conn.Provider)
	}
	if conn.Provider == ProviderCodex {
		if !conn.APIKey.IsZero() {
			return fmt.Errorf("%s.api_key: a codex connection signs in with the Codex CLI login (run `codex login`), not an API key; remove api_key", prefix)
		}
		if conn.BaseURL != "" {
			return fmt.Errorf("%s.base_url: a codex connection always uses the ChatGPT Codex backend; remove base_url", prefix)
		}
	}
	if conn.BaseURL != "" {
		u, err := url.Parse(conn.BaseURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return fmt.Errorf("%s.base_url: must be an http or https URL with a host and no embedded credentials", prefix)
		}
	}
	if err := conn.APIKey.Validate(); err != nil {
		return fmt.Errorf("%s.api_key is invalid: %w", prefix, err)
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
