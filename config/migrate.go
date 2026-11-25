package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/safefs"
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
	// DroppedSettings names every v1 setting that has no place in v2, each
	// with one sentence on what replaces it or that it is gone.
	DroppedSettings []string
	Warnings        []string
}

// FormatSummary renders a concise, plain-language summary suitable for CLI
// output. It never contains secret values.
func (r MigrationReport) FormatSummary() string {
	var b strings.Builder
	if r.AlreadyMigrated {
		for _, fix := range r.PermissionsFixed {
			fmt.Fprintf(&b, "Permissions fixed: %s\n", fix)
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
	if len(r.DroppedSettings) > 0 {
		b.WriteString("Dropped v1 settings (not carried into v2):\n")
		for _, d := range r.DroppedSettings {
			fmt.Fprintf(&b, "  - %s\n", d)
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
// legacy security settings migrate via securitypolicy, and directory/file
// modes are tightened to 0700/0600.
//
// Nothing is changed until the whole migration has been computed and
// validated in memory: an unsupported version, extra YAML documents, YAML
// anchors/aliases or an invalid result are reported with the files exactly
// as they were. Every destination (secret file and env var name) is
// reserved up front so two fields never share one, and secret files are
// created with O_EXCL, so an existing credential is never replaced (a new
// name is picked). The write order is backup, then secrets, then config.yaml
// (temp file, fsync, rename); a failure after the backup names the backup
// and lists what was and was not written.
//
// Running MigrateSecrets again on an already-migrated v2 config is a no-op
// apart from tightening permissions.
func MigrateSecrets(dir string, opts MigrateOptions) (MigrationReport, error) {
	report := MigrationReport{ConfigPath: PathIn(dir)}

	td, err := openTrustedDir(dir)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return report, fmt.Errorf("config directory %s does not exist; nothing to migrate", dir)
		case errors.Is(err, safefs.ErrSymlink):
			return report, fmt.Errorf("config directory %s is a symlink; refusing to migrate a symlinked config directory — replace it with a real directory you own", dir)
		default:
			return report, fmt.Errorf("config directory %s cannot be trusted: %w", dir, err)
		}
	}
	defer td.Close()
	cfgPath := filepath.Join(td.path, FileName)
	report.ConfigPath = cfgPath
	if err := checkOwner("config directory", td.path, td.info); err != nil {
		return report, err
	}
	if _, err := td.Lstat(FileName); errors.Is(err, fs.ErrNotExist) {
		return report, fmt.Errorf("config file %s not found; nothing to migrate", cfgPath)
	}
	f, fi, err := openConfigFile(td)
	if err != nil {
		return report, err
	}
	defer f.Close()
	if !fi.Mode().IsRegular() {
		return report, fmt.Errorf("config file %s is not a regular file", cfgPath)
	}
	if err := checkOwner("config file", cfgPath, fi); err != nil {
		return report, err
	}
	rawBytes, err := readCapped(f.File, maxConfigFileBytes, "config file "+cfgPath)
	if err != nil {
		return report, err
	}

	// ---- Everything below until "mutations" only reads. ----
	doc, err := parseConfigDocument(rawBytes, cfgPath)
	if err != nil {
		return report, fmt.Errorf("%w (nothing was changed)", err)
	}
	version, err := documentVersion(doc, cfgPath)
	if err != nil {
		return report, fmt.Errorf("%w (nothing was changed)", err)
	}
	if version < 0 || version > SchemaVersion {
		return report, fmt.Errorf("%s: config version %d is not supported by this release, which migrates v1 files and checks v%d files; nothing was changed — use a CvkeHarness release that understands version %d", cfgPath, version, SchemaVersion, version)
	}

	// Idempotency: a file that already loads strictly as explicit v2 with no
	// security deprecations is left alone.
	if existing, err := DecodeStrict(rawBytes, cfgPath); err == nil && version == SchemaVersion {
		if policy, err := existing.EffectiveSecurity(); err == nil && len(policy.Deprecations()) == 0 {
			report.AlreadyMigrated = true
			fixed, err := fixConfigPermissions(td, f.File, fi, cfgPath)
			report.PermissionsFixed = fixed
			return report, err
		}
	}

	// Leniently parse v1 (or partial v2) YAML.
	var raw v1RawConfig
	if err := yaml.Unmarshal(rawBytes, &raw); err != nil {
		return report, fmt.Errorf("%s: parse YAML for migration: %s (nothing was changed)", cfgPath, secrets.Mask(err.Error()))
	}
	plan, err := buildMigratedConfig(SecretsDirIn(td.path), doc, version, &raw, opts, &report)
	if err != nil {
		return report, fmt.Errorf("%w (nothing was changed)", err)
	}
	plan.cfg.sourcePath = cfgPath
	plan.cfg.Normalize()
	if err := plan.cfg.Validate(); err != nil {
		return report, fmt.Errorf("migrated config failed validation (nothing was changed): %w", err)
	}
	if _, err := yaml.Marshal(plan.cfg); err != nil {
		return report, fmt.Errorf("marshal migrated v2 config (nothing was changed): %w", err)
	}

	// ---- Mutations: permissions, backup, secrets, config. ----
	fixed, err := fixConfigPermissions(td, f.File, fi, cfgPath)
	report.PermissionsFixed = fixed
	if err != nil {
		return report, fmt.Errorf("%w (nothing else was changed)", err)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	backupPath, err := writeBackup(cfgPath, rawBytes, nowFn().UTC())
	if err != nil {
		return report, fmt.Errorf("write backup of %s: %w (config.yaml was not changed)", cfgPath, err)
	}
	report.BackupPath = backupPath

	written, err := plan.writeSecrets(td, &report)
	if err != nil {
		return report, afterBackupError("writing secret files", err, backupPath, written)
	}
	plan.cfg.Normalize()
	if err := plan.cfg.Validate(); err != nil {
		return report, afterBackupError("validating the final config", err, backupPath, written)
	}
	outBytes, err := yaml.Marshal(plan.cfg)
	if err != nil {
		return report, afterBackupError("encoding the final config", err, backupPath, written)
	}
	if err := writeFileAtomic(cfgPath, outBytes, 0o600); err != nil {
		return report, afterBackupError("writing "+cfgPath, err, backupPath, written)
	}
	return report, nil
}

// afterBackupError explains a failure that happened after the backup was
// written: where the original is, that config.yaml is unchanged, and which
// secret files exist now.
func afterBackupError(stage string, err error, backup string, written []string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "migration stopped while %s: %v. Your original configuration is saved in %s and config.yaml was not changed.", stage, err, backup)
	if len(written) == 0 {
		b.WriteString(" No secret files were written.")
	} else {
		fmt.Fprintf(&b, " These secret files were written and hold copies of the old inline secrets (a retry picks new names; delete them if you do not retry): %s.", strings.Join(written, ", "))
	}
	b.WriteString(" Fix the problem above and run \"cvkeharness config migrate-secrets\" again.")
	return errors.New(b.String())
}

// fixConfigPermissions tightens the verified config dir to 0700 and the
// opened config file to 0600 (fchmod on the descriptor that was read).
func fixConfigPermissions(td *trustedDir, f *os.File, fi fs.FileInfo, cfgPath string) ([]string, error) {
	fixed, err := tightenDir("config directory", td)
	if err != nil {
		return fixed, err
	}
	if ownershipChecks {
		if perm := fi.Mode().Perm(); perm != 0o600 {
			if err := chmodOpenFile(f, 0o600); err != nil {
				return fixed, fmt.Errorf("tighten permissions on %s to 0600: %w", cfgPath, err)
			}
			fixed = append(fixed, fmt.Sprintf("%s (%04o -> 0600)", cfgPath, perm))
		}
	}
	return fixed, nil
}

// migrationPlan is a fully computed migration: the v2 config with tentative
// secret_refs and the secret files still to be written.
type migrationPlan struct {
	cfg        *Config
	secretsDir string
	files      []*plannedSecretFile
	fileNames  map[string]bool // reserved file names in secretsDir
	envNames   map[string]bool // reserved env var names (upper-case)
}

type plannedSecretFile struct {
	field  string
	name   string
	value  string
	report int // index into MigrationReport.MovedSecrets
	assign func(SecretRef)
}

// reserveFile returns a file name based on base that no other planned
// secret uses.
func (p *migrationPlan) reserveFile(base string) string {
	name := base
	for i := 2; p.fileNames[name]; i++ {
		name = fmt.Sprintf("%s_%d", base, i)
	}
	p.fileNames[name] = true
	return name
}

// reserveEnv returns an env var name based on base that no other
// destination, existing env:// reference or env_passthrough entry uses.
func (p *migrationPlan) reserveEnv(base string) string {
	name := base
	for i := 2; p.envNames[strings.ToUpper(name)]; i++ {
		name = fmt.Sprintf("%s_%d", base, i)
	}
	p.envNames[strings.ToUpper(name)] = true
	return name
}

// moveSecret plans one inline secret's destination and records it.
func (p *migrationPlan) moveSecret(report *MigrationReport, useEnv bool, field, fileBase, envBase, value string, assign func(SecretRef)) error {
	if useEnv {
		envVar := p.reserveEnv(envBase)
		ref, err := formatEnvRef(envVar)
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		assign(ref)
		report.MovedSecrets = append(report.MovedSecrets, MovedSecret{Field: field, Destination: ref, EnvVar: envVar})
		return nil
	}
	name := p.reserveFile(fileBase)
	ref, err := formatFileRef(filepath.Join(p.secretsDir, name))
	if err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	assign(ref)
	report.MovedSecrets = append(report.MovedSecrets, MovedSecret{Field: field, Destination: ref})
	p.files = append(p.files, &plannedSecretFile{field: field, name: name, value: value, report: len(report.MovedSecrets) - 1, assign: assign})
	return nil
}

// writeSecrets creates every planned secret file with O_EXCL inside the
// verified secrets directory. A name taken on disk is never replaced: the
// next free name is used and the config and report follow it. It returns
// the paths it created.
func (p *migrationPlan) writeSecrets(td *trustedDir, report *MigrationReport) ([]string, error) {
	if len(p.files) == 0 {
		return nil, nil
	}
	sd, fixed, err := prepareSecretsDir(td)
	report.PermissionsFixed = append(report.PermissionsFixed, fixed...)
	if err != nil {
		return nil, err
	}
	defer sd.Close()
	var written []string
	for _, s := range p.files {
		name, err := createSecretFile(sd.path, s.name, s.value, p.fileNames)
		if err != nil {
			return written, fmt.Errorf("%s: %w", s.field, err)
		}
		path := filepath.Join(sd.path, name)
		written = append(written, path)
		if name != s.name {
			ref, err := formatFileRef(path)
			if err != nil {
				return written, err
			}
			s.assign(ref)
			report.MovedSecrets[s.report].Destination = ref
			report.Warnings = append(report.Warnings, fmt.Sprintf("%s already existed and was left untouched; %s now uses %s", filepath.Join(sd.path, s.name), s.field, path))
		}
	}
	syncDir(sd.path)
	return written, nil
}

// prepareSecretsDir creates (0700) or verifies the secrets directory inside
// the verified config dir: never a symlink, owned by you, tightened to 0700.
func prepareSecretsDir(td *trustedDir) (*trustedDir, []string, error) {
	path := td.ChildPath(SecretsDirName)
	switch fi, err := td.Lstat(SecretsDirName); {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, nil, fmt.Errorf("create secrets directory %s: %w", path, err)
		}
	case err != nil:
		return nil, nil, fmt.Errorf("inspect secrets directory %s: %w", path, err)
	case fi.Mode()&fs.ModeSymlink != 0:
		return nil, nil, fmt.Errorf("secrets directory %s is a symlink; replace it with a real directory you own (mode 0700)", path)
	case !fi.IsDir():
		return nil, nil, fmt.Errorf("secrets directory %s exists but is not a directory; move it aside", path)
	}
	sd, err := openTrustedDir(path)
	if err != nil {
		return nil, nil, describeOpenError("secrets directory", path, err)
	}
	fixed, err := tightenDir("secrets directory", sd)
	if err != nil {
		_ = sd.Close()
		return nil, nil, err
	}
	return sd, fixed, nil
}

// createSecretFile writes value to a new 0600 file in dir named base, or
// base_2, base_3, ... when a name already exists on disk or is reserved for
// another planned secret. Existing files are never opened for writing.
func createSecretFile(dir, base, value string, reserved map[string]bool) (string, error) {
	for i := 1; i <= 100; i++ {
		name := base
		if i > 1 {
			name = fmt.Sprintf("%s_%d", base, i)
			if reserved[name] {
				continue
			}
		}
		path := filepath.Join(dir, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("create secret file %s: %w", path, err)
		}
		werr := f.Chmod(0o600)
		if werr == nil {
			_, werr = f.WriteString(value + "\n")
		}
		if werr == nil {
			werr = f.Sync()
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			_ = os.Remove(path)
			return "", fmt.Errorf("write secret file %s: %w", path, werr)
		}
		reserved[name] = true
		return name, nil
	}
	return "", fmt.Errorf("no free file name for %s in %s; remove old copies and retry", base, dir)
}

func syncDir(dir string) {
	if handle, err := os.Open(dir); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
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

// buildMigratedConfig computes the whole migration in memory. It performs no
// I/O: inline secrets get tentative destinations in secretsDir (or env
// names), reserved so no two fields share one; MigrateSecrets writes them
// later.
func buildMigratedConfig(secretsDir string, doc *yaml.Node, fileVersion int, raw *v1RawConfig, opts MigrateOptions, report *MigrationReport) (*migrationPlan, error) {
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
			report.Warnings = append(report.Warnings, fmt.Sprintf("ignored unsupported legacy api_keys entry %s", displayKey(k)))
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
	ensureConn := func(b ModelBinding) {
		if _, ok := cfg.Connections[b.Connection]; !ok && supportedProvider(b.Connection) {
			cfg.Connections[b.Connection] = Connection{Provider: b.Connection}
		}
	}
	primary := resolveV1Role(raw, "primary", map[string]bool{})
	if !primary.IsZero() {
		cfg.Models.Primary = primary
		ensureConn(primary)
	}
	fastFrom := chooseFast(raw, cfg.Models.Primary, report)
	if fastFrom.binding != (ModelBinding{}) {
		cfg.Models.Fast = fastFrom.binding
		ensureConn(fastFrom.binding)
	}

	// Warn if any other v1 role had a distinct model that was dropped during collapse.
	for _, role := range []string{"safety_judge", "safety_advisor", "classifier", "verifier", "planning", "execution", "curation"} {
		if role == fastFrom.role {
			continue
		}
		resolved := resolveV1Role(raw, role, map[string]bool{})
		if !resolved.IsZero() && resolved != cfg.Models.Primary && resolved != cfg.Models.Fast {
			report.Warnings = append(report.Warnings, fmt.Sprintf("v1 role models.%s (%s / %s) was collapsed; v2 uses only primary and fast", role, resolved.Connection, resolved.Model))
		}
	}

	// 3. Migrate security policy via securitypolicy.
	sec, notices, err := migrateSecuritySelection(raw, fileVersion)
	if err != nil {
		return nil, fmt.Errorf("migrate security policy: %w", err)
	}
	cfg.Security = sec
	report.SecurityNotices = notices

	// 4. Plan inline secrets: file:// (0600 under secretsDir) or env://, with
	//    every destination reserved before anything is written.
	plan := &migrationPlan{cfg: cfg, secretsDir: secretsDir, fileNames: map[string]bool{}, envNames: map[string]bool{}}
	for _, ref := range cfg.allSecretRefs() {
		if v, ok := ref.envVar(); ok {
			plan.envNames[strings.ToUpper(v)] = true
		}
	}
	for _, name := range cfg.EnvPassthrough {
		plan.envNames[strings.ToUpper(strings.TrimSpace(name))] = true
	}

	connIDs := make([]string, 0, len(cfg.Connections))
	for id := range cfg.Connections {
		connIDs = append(connIDs, id)
	}
	sort.Strings(connIDs)
	for _, id := range connIDs {
		conn := cfg.Connections[id]
		if !conn.APIKey.IsZero() && conn.APIKey.Validate() != nil {
			setKey := func(ref SecretRef) {
				c := cfg.Connections[id]
				c.APIKey = ref
				cfg.Connections[id] = c
			}
			if err := plan.moveSecret(report, opts.UseEnv, fmt.Sprintf("connections.%s.api_key", id),
				safeSecretFilename(id+"_api_key"), envVarNameForConnection(id), string(conn.APIKey), setKey); err != nil {
				return nil, err
			}
		}
		conn = cfg.Connections[id]
		if !conn.AuthFile.IsZero() && conn.AuthFile.Validate() != nil {
			field := fmt.Sprintf("connections.%s.auth_file", id)
			setAuth := func(ref SecretRef) {
				c := cfg.Connections[id]
				c.AuthFile = ref
				cfg.Connections[id] = c
			}
			rawAuth := expandHomeTilde(string(conn.AuthFile))
			if filepath.IsAbs(rawAuth) {
				ref, err := formatFileRef(rawAuth)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", field, err)
				}
				setAuth(ref)
				report.MovedSecrets = append(report.MovedSecrets, MovedSecret{Field: field, Destination: ref})
			} else if err := plan.moveSecret(report, opts.UseEnv, field,
				safeSecretFilename(id+"_auth_file"), envVarNameForField(id+"_auth_file"), rawAuth, setAuth); err != nil {
				return nil, err
			}
		}
	}

	if !cfg.Tools.TavilyAPIKey.IsZero() && cfg.Tools.TavilyAPIKey.Validate() != nil {
		setTavily := func(ref SecretRef) { cfg.Tools.TavilyAPIKey = ref }
		if err := plan.moveSecret(report, opts.UseEnv, "tools.tavily_api_key",
			"tavily_api_key", "TAVILY_API_KEY", string(cfg.Tools.TavilyAPIKey), setTavily); err != nil {
			return nil, err
		}
	}

	report.DroppedSettings = droppedSettings(doc)
	return plan, nil
}

type fastChoice struct {
	role    string
	binding ModelBinding
}

// chooseFast picks models.fast (v2's cheap model and approval Advisor). An
// explicit v2 fast or an explicit v1 safety_advisor decides on its own,
// including an advisor that inherits primary (fast stays unset, so the
// advisor keeps using primary). Only when neither is set is the cheaper
// safety_judge / classifier / curation model used, and the summary says so.
func chooseFast(raw *v1RawConfig, primary ModelBinding, report *MigrationReport) fastChoice {
	decide := func(role string) fastChoice {
		b := resolveV1Role(raw, role, map[string]bool{})
		if b.IsZero() || b == primary {
			if !primary.IsZero() {
				report.ModelChanges = append(report.ModelChanges, fmt.Sprintf("v1 models.%s used primary (%s / %s); models.fast is left unset so it keeps using primary", role, primary.Connection, primary.Model))
			}
			return fastChoice{role: role}
		}
		if role != "fast" {
			report.ModelChanges = append(report.ModelChanges, fmt.Sprintf("models.fast set from v1 %s (%s / %s); v2 also uses it as the approval advisor", role, b.Connection, b.Model))
		}
		return fastChoice{role: role, binding: b}
	}
	switch {
	case !raw.Models.Fast.isZero():
		return decide("fast")
	case !raw.Models.SafetyAdvisor.isZero():
		return decide("safety_advisor")
	}
	for _, role := range []string{"safety_judge", "classifier", "curation"} {
		b := resolveV1Role(raw, role, map[string]bool{})
		if b.IsZero() || b == primary {
			continue
		}
		report.ModelChanges = append(report.ModelChanges, fmt.Sprintf("models.fast set from v1 %s (%s / %s); v2 also uses it as the approval advisor, which in v1 used primary — clear models.fast to keep primary", role, b.Connection, b.Model))
		return fastChoice{role: role, binding: b}
	}
	if !primary.IsZero() {
		report.ModelChanges = append(report.ModelChanges, fmt.Sprintf("collapsed v1 roles into models.primary (%s / %s); models.fast inherits primary", primary.Connection, primary.Model))
	}
	return fastChoice{}
}

// migratedV1Keys are top-level v1 keys MigrateSecrets carries into v2.
var migratedV1Keys = map[string]bool{
	"version": true, "connections": true, "models": true, "provider": true,
	"api_keys": true, "base_url": true, "model": true, "default_model": true,
	"planning_model": true, "execution_model": true, "curation_model": true,
	"safety_mode": true, "safety_model": true, "capability_policy": true,
	"security": true, "sandbox": true, "env_passthrough": true, "tools": true,
}

// droppedV1Settings explains, in one sentence each, what happened to every
// v1 setting that v2 does not carry over.
var droppedV1Settings = map[string]string{
	"max_tokens":                 "gone; v2 has no output token limit setting",
	"max_iterations":             "gone; v2 has no agent iteration limit setting",
	"log_level":                  "gone; v2 has no log level setting",
	"allowed_commands":           "replaced by the security policy: security.profile and security.overrides decide which commands may run without asking",
	"routing_enabled":            "gone; model routing was removed and v2 uses only models.primary and models.fast",
	"routing_mode":               "gone; model routing was removed and v2 uses only models.primary and models.fast",
	"routing_min_confidence":     "gone; model routing was removed and v2 uses only models.primary and models.fast",
	"approved_models":            "gone; v2 uses only the models.primary and models.fast bindings",
	"favorite_models":            "gone; v2 uses only the models.primary and models.fast bindings",
	"memory_capture":             "gone; v2 has no memory capture setting",
	"memory_dir":                 "gone; v2 has no memory directory setting",
	"state_db_path":              "gone; v2 has no state database path setting",
	"debug_prompt_dumps":         "gone; v2 has no prompt dump setting",
	"prompt_dump_dir":            "gone; v2 has no prompt dump setting",
	"prompt_dump_retention_days": "gone; v2 has no prompt dump setting",
	"setup_agent_mode":           "gone; v2 has no setup agent mode",
	"web_search":                 "gone; the Tavily key now lives in tools.tavily_api_key (moved from api_keys.tavily) and the other web_search options have no v2 setting",
	"recovery":                   "gone from config.yaml; v2 has no recovery section yet",
}

// droppedSettings lists every top-level key (and capability_policy key)
// that the migration does not carry into v2.
func droppedSettings(doc *yaml.Node) []string {
	keys := topLevelKeys(doc)
	names := make([]string, 0, len(keys))
	for k := range keys {
		if !migratedV1Keys[k] {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	var out []string
	for _, k := range names {
		note, known := droppedV1Settings[k]
		if !known {
			note = "not a v1 or v2 setting; dropped"
		}
		out = append(out, fmt.Sprintf("%s: %s", displayKeyPlain(k), note))
	}
	if cp, ok := keys["capability_policy"]; ok && cp.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(cp.Content); i += 2 {
			if cp.Content[i].Value == "script_write_dir" {
				out = append(out, "capability_policy.script_write_dir: gone; scripts are no longer written to a configurable directory, and running them is governed by the security policy")
			}
		}
	}
	return out
}

// displayKeyPlain prints a plain identifier key as-is and anything else
// through displayKey.
func displayKeyPlain(k string) string {
	for _, r := range k {
		if !(r == '_' || r == '-' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return displayKey(k)
		}
	}
	if len(k) > 64 {
		return displayKey(k)
	}
	return k
}

// migrateSecuritySelection returns the v2 selection with every legacy pin
// written out as an explicit override at version 2, so the result means the
// same thing when it is loaded again. A v1 file without a security block is
// a legacy selection too (v1's implicit default was the reasonable profile),
// so it goes through the same securitypolicy legacy resolution as an
// explicit one; only a file that already declares version 2 gets the v2
// default.
func migrateSecuritySelection(raw *v1RawConfig, fileVersion int) (*securitypolicy.Selection, []securitypolicy.Deprecation, error) {
	var sel *securitypolicy.Selection
	switch {
	case raw.Security != nil:
		sel = raw.Security.Clone()
	case fileVersion >= SchemaVersion && raw.SafetyMode == "" && raw.CapabilityPolicy == (v1CapabilityPolicy{}):
		sel = securitypolicy.DefaultSelection()
	default:
		sel = synthesizeLegacySecurity(raw)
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
