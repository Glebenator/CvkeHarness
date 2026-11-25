package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
	"gopkg.in/yaml.v3"
)

// MigrateOptions controls v1-to-v2 config and secret migration.
type MigrateOptions struct {
	// UseEnv rewrites inline secrets to env:// references instead of writing
	// 0600 files under ~/.cvkeharness/secrets/.
	UseEnv bool
	// Now overrides the UTC clock for backup timestamps (defaults to time.Now).
	Now func() time.Time
}

// MovedSecret describes one migrated credential field without storing its value.
type MovedSecret struct {
	Field       string
	Destination SecretRef
	EnvVar      string
}

// MigrationReport summarizes the outcome of MigrateSecrets. It never contains
// raw secret values.
type MigrationReport struct {
	ConfigPath       string
	BackupPath       string
	AlreadyMigrated  bool
	PermissionsFixed []string
	MovedSecrets     []MovedSecret
	ModelChanges     []string
	SecurityNotices  []securitypolicy.Deprecation
	Warnings         []string
}

// FormatSummary renders a concise, plain-language summary suitable for CLI
// output. It never contains secret values.
func (r MigrationReport) FormatSummary() string {
	var b strings.Builder
	if r.AlreadyMigrated {
		if len(r.PermissionsFixed) > 0 {
			for _, fix := range r.PermissionsFixed {
				fmt.Fprintf(&b, "Permissions fixed: %s\n", fix)
			}
		}
		fmt.Fprintf(&b, "Config at %s is already migrated (v2); no changes needed.\n", r.ConfigPath)
		return secrets.Mask(b.String())
	}

	fmt.Fprintf(&b, "Migrated %s to v2 format.\n", r.ConfigPath)
	if r.BackupPath != "" {
		fmt.Fprintf(&b, "Backup: %s (mode 0600)\n", r.BackupPath)
	}
	for _, fix := range r.PermissionsFixed {
		fmt.Fprintf(&b, "Permissions fixed: %s\n", fix)
	}
	if len(r.MovedSecrets) > 0 {
		b.WriteString("Secrets migrated:\n")
		for _, m := range r.MovedSecrets {
			if m.EnvVar != "" {
				fmt.Fprintf(&b, "  - %s -> %s (export %s in your environment)\n", m.Field, m.Destination.SafeDisplay(), m.EnvVar)
			} else {
				fmt.Fprintf(&b, "  - %s -> %s\n", m.Field, m.Destination.SafeDisplay())
			}
		}
	}
	if len(r.ModelChanges) > 0 {
		b.WriteString("Models:\n")
		for _, ch := range r.ModelChanges {
			fmt.Fprintf(&b, "  - %s\n", ch)
		}
	}
	if len(r.SecurityNotices) > 0 {
		b.WriteString("Security policy migration:\n")
		for _, n := range r.SecurityNotices {
			fmt.Fprintf(&b, "  - %s (%s -> %s): %s\n", n.Field, n.From, n.To, n.Message)
		}
	}
	if len(r.Warnings) > 0 {
		b.WriteString("Notes:\n")
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "  - %s\n", w)
		}
	}
	if r.BackupPath != "" {
		fmt.Fprintf(&b, "Once verified, remove the backup containing old plaintext values: rm %s\n", r.BackupPath)
	}
	return secrets.Mask(b.String())
}

// MigrateSecrets upgrades a v1 (or partially migrated) config.yaml inside dir
// to v2: inline secrets become 0600 files under dir/secrets/ (or env:// refs
// when opts.UseEnv is true), v1's 8 model roles collapse to Primary + Fast,
// legacy security settings migrate via securitypolicy, directory/file modes
// are tightened to 0700/0600, and a 0600 timestamped backup is saved first.
// Running MigrateSecrets again on an already-migrated v2 config is a no-op.
func MigrateSecrets(dir string, opts MigrateOptions) (MigrationReport, error) {
	cfgPath := PathIn(dir)
	report := MigrationReport{ConfigPath: cfgPath}

	// Verify existence and reject symlinks before reading or changing modes.
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return report, fmt.Errorf("config directory %s does not exist; nothing to migrate", dir)
		}
		return report, fmt.Errorf("inspect config directory %s: %w", dir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return report, fmt.Errorf("config directory %s is a symlink; refusing to migrate a symlinked config directory", dir)
	}
	if !dirInfo.IsDir() {
		return report, fmt.Errorf("config directory %s is not a directory", dir)
	}

	fileInfo, err := os.Lstat(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return report, fmt.Errorf("config file %s not found; nothing to migrate", cfgPath)
		}
		return report, fmt.Errorf("inspect config file %s: %w", cfgPath, err)
	}
	if fileInfo.Mode()&os.ModeSymlink != 0 {
		return report, fmt.Errorf("config file %s is a symlink; refusing to migrate a symlinked config file", cfgPath)
	}
	if !fileInfo.Mode().IsRegular() {
		return report, fmt.Errorf("config file %s is not a regular file", cfgPath)
	}

	// Tighten permissions (v1 created ~/.cvkeharness with 0755) while verifying ownership.
	if err := tightenDirPerm(dir, dirInfo, &report); err != nil {
		return report, err
	}
	if err := tightenFilePerm(cfgPath, fileInfo, &report); err != nil {
		return report, err
	}

	f, err := os.Open(cfgPath)
	if err != nil {
		return report, fmt.Errorf("open config file %s: %w", cfgPath, err)
	}
	rawBytes, readErr := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	_ = f.Close()
	if readErr != nil {
		return report, fmt.Errorf("read config file %s: %w", cfgPath, readErr)
	}
	if len(rawBytes) > maxConfigFileBytes {
		return report, fmt.Errorf("config file %s exceeds %d byte limit", cfgPath, maxConfigFileBytes)
	}

	// Idempotency check: if the file already decodes strictly as v2 with
	// explicit version 2, valid secret_refs, and zero security deprecations,
	// leave it untouched.
	if existing, err := DecodeStrict(rawBytes, cfgPath); err == nil {
		var versionProbe struct {
			Version int `yaml:"version"`
		}
		_ = yaml.Unmarshal(rawBytes, &versionProbe)
		if versionProbe.Version == SchemaVersion && len(existing.Deprecations()) == 0 {
			report.AlreadyMigrated = true
			return report, nil
		}
	}

	// Leniently parse v1 (or partial v2) YAML.
	var raw v1RawConfig
	if err := yaml.Unmarshal(rawBytes, &raw); err != nil {
		return report, fmt.Errorf("%s: parse YAML for migration: %w", cfgPath, err)
	}

	v2Cfg, err := buildMigratedConfig(dir, &raw, opts, &report)
	if err != nil {
		return report, err
	}

	v2Cfg.sourcePath = cfgPath
	v2Cfg.Normalize()
	if err := v2Cfg.Validate(); err != nil {
		return report, fmt.Errorf("migrated config failed validation: %w", err)
	}

	// Write timestamped 0600 backup before overwriting config.yaml.
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	backupPath, err := writeBackup(cfgPath, rawBytes, nowFn().UTC())
	if err != nil {
		return report, fmt.Errorf("write backup of %s: %w", cfgPath, err)
	}
	report.BackupPath = backupPath

	outBytes, err := yaml.Marshal(v2Cfg)
	if err != nil {
		return report, fmt.Errorf("marshal migrated v2 config: %w", err)
	}
	if err := writeFileAtomic(cfgPath, outBytes, 0o600); err != nil {
		return report, fmt.Errorf("write migrated config %s: %w", cfgPath, err)
	}

	return report, nil
}

func tightenDirPerm(dir string, fi os.FileInfo, report *MigrationReport) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if err := checkOwner("config directory", dir, fi); err != nil {
		return err
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("tighten permissions on %s to 0700: %w", dir, err)
		}
		report.PermissionsFixed = append(report.PermissionsFixed, fmt.Sprintf("%s (%04o -> 0700)", dir, fi.Mode().Perm()))
	}
	return CheckDirPermissions(dir)
}

func tightenFilePerm(path string, fi os.FileInfo, report *MigrationReport) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if err := checkOwner("config file", path, fi); err != nil {
		return err
	}
	if fi.Mode().Perm() != 0o600 {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("tighten permissions on %s to 0600: %w", path, err)
		}
		report.PermissionsFixed = append(report.PermissionsFixed, fmt.Sprintf("%s (%04o -> 0600)", path, fi.Mode().Perm()))
	}
	return CheckFilePermissions(path)
}

// v1RawConfig captures v1's config.yaml fields plus v2 fields so MigrateSecrets
// can upgrade v1 configs and partially-migrated configs cleanly.
type v1RawConfig struct {
	Version          int                       `yaml:"version"`
	Connections      map[string]v1Connection   `yaml:"connections"`
	Models           v1ModelRoles              `yaml:"models"`
	Provider         string                    `yaml:"provider"`
	APIKeys          map[string]string         `yaml:"api_keys"`
	BaseURL          string                    `yaml:"base_url"`
	Model            string                    `yaml:"model"`
	DefaultModel     string                    `yaml:"default_model"`
	PlanningModel    string                    `yaml:"planning_model"`
	ExecutionModel   string                    `yaml:"execution_model"`
	CurationModel    string                    `yaml:"curation_model"`
	SafetyMode       string                    `yaml:"safety_mode"`
	SafetyModel      string                    `yaml:"safety_model"`
	CapabilityPolicy v1CapabilityPolicy        `yaml:"capability_policy"`
	Security         *securitypolicy.Selection `yaml:"security"`
	Sandbox          SandboxMode               `yaml:"sandbox"`
	EnvPassthrough   []string                  `yaml:"env_passthrough"`
	Tools            ToolsConfig               `yaml:"tools"`
}

type v1Connection struct {
	Name     string `yaml:"name"`
	Provider string `yaml:"provider"`
	BaseURL  string `yaml:"base_url"`
	APIKey   string `yaml:"api_key"`
	AuthFile string `yaml:"auth_file"`
}

type v1ModelBinding struct {
	Connection string `yaml:"connection"`
	Model      string `yaml:"model"`
	Inherit    string `yaml:"inherit"`
}

func (b v1ModelBinding) isZero() bool {
	return strings.TrimSpace(b.Connection) == "" && strings.TrimSpace(b.Model) == "" && strings.TrimSpace(b.Inherit) == ""
}

type v1ModelRoles struct {
	Primary       v1ModelBinding `yaml:"primary"`
	Fast          v1ModelBinding `yaml:"fast"`
	SafetyJudge   v1ModelBinding `yaml:"safety_judge"`
	SafetyAdvisor v1ModelBinding `yaml:"safety_advisor"`
	Classifier    v1ModelBinding `yaml:"classifier"`
	Verifier      v1ModelBinding `yaml:"verifier"`
	Planning      v1ModelBinding `yaml:"planning"`
	Execution     v1ModelBinding `yaml:"execution"`
	Curation      v1ModelBinding `yaml:"curation"`
}

type v1CapabilityPolicy struct {
	PythonScripts         string `yaml:"python_scripts"`
	AutonomousDiagnostics string `yaml:"autonomous_diagnostics"`
	NetworkProbes         string `yaml:"network_probes"`
	InstallMissingTools   string `yaml:"install_missing_tools"`
}

func buildMigratedConfig(dir string, raw *v1RawConfig, opts MigrateOptions, report *MigrationReport) (*Config, error) {
	cfg := &Config{
		Version:        SchemaVersion,
		Connections:    make(map[string]Connection),
		Sandbox:        raw.Sandbox,
		EnvPassthrough: append([]string(nil), raw.EnvPassthrough...),
		Tools:          raw.Tools,
	}

	// 1. Materialize connections from explicit v1 connections and legacy flat fields.
	for id, c := range raw.Connections {
		cfg.Connections[id] = Connection{
			Name:     strings.TrimSpace(c.Name),
			Provider: strings.ToLower(strings.TrimSpace(c.Provider)),
			BaseURL:  strings.TrimSpace(c.BaseURL),
			APIKey:   SecretRef(strings.TrimSpace(c.APIKey)),
			AuthFile: SecretRef(strings.TrimSpace(c.AuthFile)),
		}
	}

	legacyProv := strings.ToLower(strings.TrimSpace(raw.Provider))
	if len(cfg.Connections) == 0 && supportedProvider(legacyProv) {
		conn := Connection{
			Provider: legacyProv,
			APIKey:   SecretRef(strings.TrimSpace(raw.APIKeys[legacyProv])),
		}
		if legacyProv == "lmstudio" {
			conn.BaseURL = strings.TrimSpace(raw.BaseURL)
		}
		cfg.Connections[legacyProv] = conn
	}
	if strings.TrimSpace(raw.BaseURL) != "" {
		if _, exists := cfg.Connections["lmstudio"]; !exists && (legacyProv == "" || legacyProv == "lmstudio") {
			cfg.Connections["lmstudio"] = Connection{
				Provider: "lmstudio",
				BaseURL:  strings.TrimSpace(raw.BaseURL),
			}
		}
	}

	// Preserve any remaining provider API keys from v1 api_keys map.
	apiKeyNames := make([]string, 0, len(raw.APIKeys))
	for k := range raw.APIKeys {
		apiKeyNames = append(apiKeyNames, k)
	}
	sort.Strings(apiKeyNames)
	for _, k := range apiKeyNames {
		val := strings.TrimSpace(raw.APIKeys[k])
		if val == "" {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(k))
		if low == "tavily" {
			if cfg.Tools.TavilyAPIKey.IsZero() {
				cfg.Tools.TavilyAPIKey = SecretRef(val)
			}
			continue
		}
		if !supportedProvider(low) {
			report.Warnings = append(report.Warnings, fmt.Sprintf("ignored unsupported legacy api_keys entry %q", k))
			continue
		}
		existing, exists := cfg.Connections[low]
		if !exists {
			cfg.Connections[low] = Connection{Provider: low, APIKey: SecretRef(val)}
		} else if existing.APIKey.IsZero() {
			existing.APIKey = SecretRef(val)
			cfg.Connections[low] = existing
		} else if string(existing.APIKey) != val {
			savedID := uniqueSavedConnectionID(cfg.Connections, low)
			cfg.Connections[savedID] = Connection{
				Name:     "Previously saved " + low,
				Provider: low,
				APIKey:   SecretRef(val),
			}
		}
	}

	// 2. Collapse v1's 8 model roles into Primary + Fast.
	primary := resolveV1Role(raw, "primary", map[string]bool{})
	if !primary.IsZero() {
		cfg.Models.Primary = primary
		// Ensure the connection exists if synthesized from a legacy provider string.
		if _, ok := cfg.Connections[primary.Connection]; !ok && supportedProvider(primary.Connection) {
			cfg.Connections[primary.Connection] = Connection{Provider: primary.Connection}
		}
	}

	// Pick Fast from explicit v2 fast, then v1 safety_advisor -> safety_judge -> classifier -> curation -> legacy safety_model.
	fastCandidates := []struct {
		name string
		b    ModelBinding
	}{
		{"fast", resolveV1Role(raw, "fast", map[string]bool{})},
		{"safety_advisor", resolveV1Role(raw, "safety_advisor", map[string]bool{})},
		{"safety_judge", resolveV1Role(raw, "safety_judge", map[string]bool{})},
		{"classifier", resolveV1Role(raw, "classifier", map[string]bool{})},
		{"curation", resolveV1Role(raw, "curation", map[string]bool{})},
	}
	var chosenFastFrom string
	for _, cand := range fastCandidates {
		if cand.b.IsZero() || cand.b == cfg.Models.Primary {
			continue
		}
		if _, ok := cfg.Connections[cand.b.Connection]; !ok && supportedProvider(cand.b.Connection) {
			cfg.Connections[cand.b.Connection] = Connection{Provider: cand.b.Connection}
		}
		cfg.Models.Fast = cand.b
		chosenFastFrom = cand.name
		break
	}
	if chosenFastFrom != "" && chosenFastFrom != "fast" {
		report.ModelChanges = append(report.ModelChanges, fmt.Sprintf("models.fast set from v1 %s (%s / %s)", chosenFastFrom, cfg.Models.Fast.Connection, cfg.Models.Fast.Model))
	} else if cfg.Models.Fast.IsZero() && !cfg.Models.Primary.IsZero() {
		report.ModelChanges = append(report.ModelChanges, fmt.Sprintf("collapsed v1 roles into models.primary (%s / %s); models.fast inherits primary", cfg.Models.Primary.Connection, cfg.Models.Primary.Model))
	}

	// Warn if any other v1 role had a distinct model that was dropped during collapse.
	for _, role := range []string{"safety_judge", "safety_advisor", "classifier", "verifier", "planning", "execution", "curation"} {
		if role == chosenFastFrom {
			continue
		}
		resolved := resolveV1Role(raw, role, map[string]bool{})
		if !resolved.IsZero() && resolved != cfg.Models.Primary && resolved != cfg.Models.Fast {
			report.Warnings = append(report.Warnings, fmt.Sprintf("v1 role models.%s (%s / %s) was collapsed; v2 uses only primary and fast", role, resolved.Connection, resolved.Model))
		}
	}

	// 3. Migrate security policy via securitypolicy.
	sec, notices, err := migrateSecuritySelection(raw)
	if err != nil {
		return nil, fmt.Errorf("migrate security policy: %w", err)
	}
	cfg.Security = sec
	report.SecurityNotices = notices

	// 4. Migrate inline secrets to file:// (0600 under dir/secrets/) or env://.
	secretsDir := SecretsDirIn(dir)
	secretsDirCreated := false
	writeSecret := func(filename, value string) (SecretRef, error) {
		if !secretsDirCreated {
			if err := ensureSecureDir(secretsDir); err != nil {
				return "", err
			}
			secretsDirCreated = true
		}
		targetPath := filepath.Join(secretsDir, filename)
		if err := writeFileAtomic(targetPath, []byte(value+"\n"), 0o600); err != nil {
			return "", fmt.Errorf("write secret file %s: %w", targetPath, err)
		}
		return FormatFileRef(targetPath)
	}

	connIDs := make([]string, 0, len(cfg.Connections))
	for id := range cfg.Connections {
		connIDs = append(connIDs, id)
	}
	sort.Strings(connIDs)
	for _, id := range connIDs {
		conn := cfg.Connections[id]
		if !conn.APIKey.IsZero() && conn.APIKey.Validate() != nil {
			rawSecret := string(conn.APIKey)
			if opts.UseEnv {
				envVar := envVarNameForConnection(id)
				ref, err := FormatEnvRef(envVar)
				if err != nil {
					return nil, err
				}
				conn.APIKey = ref
				report.MovedSecrets = append(report.MovedSecrets, MovedSecret{
					Field:       fmt.Sprintf("connections.%s.api_key", id),
					Destination: ref,
					EnvVar:      envVar,
				})
			} else {
				ref, err := writeSecret(safeSecretFilename(id+"_api_key"), rawSecret)
				if err != nil {
					return nil, err
				}
				conn.APIKey = ref
				report.MovedSecrets = append(report.MovedSecrets, MovedSecret{
					Field:       fmt.Sprintf("connections.%s.api_key", id),
					Destination: ref,
				})
			}
		}
		if !conn.AuthFile.IsZero() && conn.AuthFile.Validate() != nil {
			rawAuth := expandHomeTilde(string(conn.AuthFile))
			if filepath.IsAbs(rawAuth) {
				ref, err := FormatFileRef(rawAuth)
				if err != nil {
					return nil, fmt.Errorf("connections.%s.auth_file: %w", id, err)
				}
				conn.AuthFile = ref
				report.MovedSecrets = append(report.MovedSecrets, MovedSecret{
					Field:       fmt.Sprintf("connections.%s.auth_file", id),
					Destination: ref,
				})
			} else if opts.UseEnv {
				envVar := envVarNameForField(id + "_auth_file")
				ref, err := FormatEnvRef(envVar)
				if err != nil {
					return nil, err
				}
				conn.AuthFile = ref
				report.MovedSecrets = append(report.MovedSecrets, MovedSecret{
					Field:       fmt.Sprintf("connections.%s.auth_file", id),
					Destination: ref,
					EnvVar:      envVar,
				})
			} else {
				ref, err := writeSecret(safeSecretFilename(id+"_auth_file"), rawAuth)
				if err != nil {
					return nil, err
				}
				conn.AuthFile = ref
				report.MovedSecrets = append(report.MovedSecrets, MovedSecret{
					Field:       fmt.Sprintf("connections.%s.auth_file", id),
					Destination: ref,
				})
			}
		}
		cfg.Connections[id] = conn
	}

	if !cfg.Tools.TavilyAPIKey.IsZero() && cfg.Tools.TavilyAPIKey.Validate() != nil {
		rawKey := string(cfg.Tools.TavilyAPIKey)
		if opts.UseEnv {
			ref := SecretRef("env://TAVILY_API_KEY")
			cfg.Tools.TavilyAPIKey = ref
			report.MovedSecrets = append(report.MovedSecrets, MovedSecret{
				Field:       "tools.tavily_api_key",
				Destination: ref,
				EnvVar:      "TAVILY_API_KEY",
			})
		} else {
			ref, err := writeSecret("tavily_api_key", rawKey)
			if err != nil {
				return nil, err
			}
			cfg.Tools.TavilyAPIKey = ref
			report.MovedSecrets = append(report.MovedSecrets, MovedSecret{
				Field:       "tools.tavily_api_key",
				Destination: ref,
			})
		}
	}

	return cfg, nil
}

func migrateSecuritySelection(raw *v1RawConfig) (*securitypolicy.Selection, []securitypolicy.Deprecation, error) {
	var sel *securitypolicy.Selection
	if raw.Security != nil {
		sel = raw.Security.Clone()
	} else if raw.SafetyMode != "" || raw.CapabilityPolicy != (v1CapabilityPolicy{}) {
		sel = synthesizeLegacySecurity(raw)
	} else {
		sel = securitypolicy.DefaultSelection()
	}

	notices := sel.Migrate()
	sel.Normalize()
	if _, err := securitypolicy.Resolve(sel); err != nil {
		return nil, nil, err
	}
	return sel, notices, nil
}

func synthesizeLegacySecurity(raw *v1RawConfig) *securitypolicy.Selection {
	// Mark version 1 so sel.Migrate() applies v1->v2 safety pinning.
	sel := &securitypolicy.Selection{Version: 1, Profile: securitypolicy.ProfileReasonable}
	switch strings.ToLower(strings.TrimSpace(raw.SafetyMode)) {
	case "llm_advisor":
		sel.Profile = securitypolicy.ProfileLLMAdvisor
	case "llm_judge":
		sel.Profile = securitypolicy.ProfileLLMJudge
	case "user_confirm_all":
		sel.Profile = securitypolicy.ProfileExtraStrict
		for _, setting := range securitypolicy.Catalog() {
			if setting.Kind == securitypolicy.KindDecision {
				_ = sel.SetOverride(setting.ID, string(securitypolicy.DecisionAsk))
			}
		}
	case "user_confirm":
		_ = sel.SetOverride(securitypolicy.SettingFileCreate, string(securitypolicy.DecisionAsk))
		_ = sel.SetOverride(securitypolicy.SettingFileAppend, string(securitypolicy.DecisionAsk))
	case "unrestricted":
		// Legacy unrestricted mapped to yolo in v1, which Migrate() converts to minimal.
		sel.Profile = securitypolicy.Profile("yolo")
	}
	if strings.ToLower(strings.TrimSpace(raw.SafetyMode)) != "user_confirm_all" {
		legacyOverrides := map[string]string{
			securitypolicy.SettingScriptExecution: raw.CapabilityPolicy.PythonScripts,
			securitypolicy.SettingReadCommands:    raw.CapabilityPolicy.AutonomousDiagnostics,
			securitypolicy.SettingNetworkAccess:   raw.CapabilityPolicy.NetworkProbes,
			securitypolicy.SettingPackageChanges:  raw.CapabilityPolicy.InstallMissingTools,
		}
		for id, value := range legacyOverrides {
			value = strings.ToLower(strings.TrimSpace(value))
			if value == "" || value == "ask" {
				continue
			}
			_ = sel.SetOverride(id, value)
		}
	}
	return sel
}

func resolveV1Role(raw *v1RawConfig, role string, seen map[string]bool) ModelBinding {
	if seen[role] {
		return ModelBinding{}
	}
	seen[role] = true

	var b v1ModelBinding
	switch role {
	case "primary":
		b = raw.Models.Primary
	case "fast":
		b = raw.Models.Fast
	case "safety_judge":
		b = raw.Models.SafetyJudge
	case "safety_advisor":
		b = raw.Models.SafetyAdvisor
	case "classifier":
		b = raw.Models.Classifier
	case "verifier":
		b = raw.Models.Verifier
	case "planning":
		b = raw.Models.Planning
	case "execution":
		b = raw.Models.Execution
	case "curation":
		b = raw.Models.Curation
	}

	if !b.isZero() {
		if inh := strings.TrimSpace(b.Inherit); inh != "" {
			return resolveV1Role(raw, inh, seen)
		}
		return ModelBinding{
			Connection: strings.TrimSpace(b.Connection),
			Model:      strings.TrimSpace(b.Model),
		}
	}

	// Legacy flat fallbacks (matching v1 models.go).
	prov := strings.ToLower(strings.TrimSpace(raw.Provider))
	switch role {
	case "primary":
		m := strings.TrimSpace(raw.DefaultModel)
		if m == "" {
			m = strings.TrimSpace(raw.Model)
		}
		if prov != "" && m != "" {
			return ModelBinding{Connection: prov, Model: normalizeV1ProviderModelID(prov, m)}
		}
	case "safety_judge":
		if raw.Models.Primary.isZero() && strings.TrimSpace(raw.SafetyModel) != "" &&
			raw.SafetyModel != raw.DefaultModel && raw.SafetyModel != raw.Model && prov != "" {
			return ModelBinding{Connection: prov, Model: normalizeV1ProviderModelID(prov, raw.SafetyModel)}
		}
	case "planning":
		if raw.Models.Primary.isZero() && strings.TrimSpace(raw.PlanningModel) != "" {
			p, m := parseV1LegacyModel(raw.PlanningModel, prov)
			return ModelBinding{Connection: p, Model: m}
		}
	case "execution":
		if raw.Models.Primary.isZero() && strings.TrimSpace(raw.ExecutionModel) != "" {
			p, m := parseV1LegacyModel(raw.ExecutionModel, prov)
			return ModelBinding{Connection: p, Model: m}
		}
	case "curation":
		if raw.Models.Primary.isZero() && strings.TrimSpace(raw.CurationModel) != "" {
			p, m := parseV1LegacyModel(raw.CurationModel, prov)
			return ModelBinding{Connection: p, Model: m}
		}
	}
	return ModelBinding{}
}

func normalizeV1ProviderModelID(prov, model string) string {
	prov = strings.TrimSpace(prov)
	model = strings.TrimSpace(model)
	if prov == "" || model == "" {
		return model
	}
	prefix := prov + "/"
	if !strings.HasPrefix(model, prefix) {
		return model
	}
	if prov == "openrouter" && (model == "openrouter/auto" || model == "openrouter/free") {
		return model
	}
	return strings.TrimPrefix(model, prefix)
}

func parseV1LegacyModel(raw, defaultProvider string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "openrouter/auto" || raw == "openrouter/free" {
		return "openrouter", raw
	}
	if prefix, model, found := strings.Cut(raw, "/"); found && supportedProvider(prefix) {
		return prefix, model
	}
	return defaultProvider, raw
}

func uniqueSavedConnectionID(conns map[string]Connection, base string) string {
	candidate := base + "-saved"
	for i := 2; ; i++ {
		if _, exists := conns[candidate]; !exists {
			return candidate
		}
		candidate = fmt.Sprintf("%s-saved-%d", base, i)
	}
}

func safeSecretFilename(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), "_-")
	if s == "" {
		return "secret"
	}
	return s
}

func envVarNameForConnection(connID string) string {
	low := strings.ToLower(strings.TrimSpace(connID))
	switch low {
	case "openrouter", "openai", "codex", "lmstudio":
		return strings.ToUpper(low) + "_API_KEY"
	default:
		return envVarNameForField("cvkeharness_" + low + "_api_key")
	}
}

func envVarNameForField(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(raw) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), "_")
	if s == "" || (s[0] >= '0' && s[0] <= '9') {
		s = "CVKEHARNESS_" + s
	}
	return s
}

func expandHomeTilde(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func writeBackup(cfgPath string, data []byte, now time.Time) (string, error) {
	stamp := now.Format("20060102T150405Z")
	base := fmt.Sprintf("%s.bak.%s", cfgPath, stamp)
	for i := 0; ; i++ {
		candidate := base
		if i > 0 {
			candidate = fmt.Sprintf("%s-%d", base, i+1)
		}
		f, err := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", err
		}
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			_ = os.Remove(candidate)
			return "", err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(candidate)
			return "", err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(candidate)
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
		return candidate, nil
	}
}
