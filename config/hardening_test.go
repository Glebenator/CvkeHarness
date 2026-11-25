package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// Regression tests for the S1-04 review findings. Each test names the finding
// it pins.

func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX ownership and mode checks do not apply on Windows")
	}
}

func mkdirMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func writeMode(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

// C1: a private config dir beneath a group/other-writable (or sticky) parent
// must not load: whoever can write the parent can swap the directory.
func TestLoadRejectsUntrustedAncestor(t *testing.T) {
	skipOnWindows(t)
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"world-writable", 0o777},
		{"group-writable", 0o775},
		{"sticky world-writable", 0o777 | os.ModeSticky},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := privateDir(t)
			shared := filepath.Join(base, "shared")
			mkdirMode(t, shared, tc.mode)
			home := filepath.Join(shared, "home")
			mkdirMode(t, home, 0o755)
			dir := filepath.Join(home, DirName)
			mkdirMode(t, dir, 0o700)
			writeMode(t, PathIn(dir), minimalValidYAML, 0o600)

			_, err := LoadFromDir(dir)
			if err == nil {
				t.Fatal("LoadFromDir accepted a config below a writable ancestor")
			}
			for _, want := range []string{shared, "chmod go-w"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q missing %q", err, want)
				}
			}
		})
	}
}

// C1: the config dir itself must not be a symlink, and nothing may be
// chmodded through one: SaveToDir used to chmod the link target first.
func TestSaveToDirRefusesSymlinkWithoutChmod(t *testing.T) {
	skipOnWindows(t)
	base := privateDir(t)
	target := filepath.Join(base, "target")
	mkdirMode(t, target, 0o755)
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	err := cfg.SaveToDir(link)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("SaveToDir(symlink) = %v, want symlink refusal", err)
	}
	if got := modeOf(t, target).Perm(); got != 0o755 {
		t.Fatalf("symlink target mode changed to %04o; must stay 0755", got)
	}
	if _, err := os.Lstat(PathIn(target)); !os.IsNotExist(err) {
		t.Fatalf("SaveToDir wrote through the symlink: %v", err)
	}

	if _, err := LoadFromDir(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("LoadFromDir(symlink) = %v, want symlink refusal", err)
	}
}

// C1: a hard-linked config file can be changed through its other name.
func TestLoadRejectsHardLinkedConfig(t *testing.T) {
	skipOnWindows(t)
	dir := writeSecureConfig(t, minimalValidYAML)
	other := filepath.Join(filepath.Dir(dir), "other.yaml")
	if err := os.Link(PathIn(dir), other); err != nil {
		t.Skipf("hard links unsupported here: %v", err)
	}
	if _, err := LoadFromDir(dir); err == nil || !strings.Contains(err.Error(), "hard link") {
		t.Fatalf("LoadFromDir(hard-linked config) = %v, want hard link refusal", err)
	}
}

// C1: the loader must not follow a symlinked ancestor that changed between
// checking and opening; with a symlinked parent of the config dir the real
// path is what gets verified (and the symlink itself lives in a trusted dir).
func TestLoadFollowsTrustedAncestorSymlink(t *testing.T) {
	skipOnWindows(t)
	base := privateDir(t)
	realHome := filepath.Join(base, "real-home")
	mkdirMode(t, realHome, 0o755)
	dir := filepath.Join(realHome, DirName)
	mkdirMode(t, dir, 0o700)
	writeMode(t, PathIn(dir), minimalValidYAML, 0o600)
	linkHome := filepath.Join(base, "home")
	if err := os.Symlink(realHome, linkHome); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromDir(filepath.Join(linkHome, DirName)); err != nil {
		t.Fatalf("LoadFromDir via trusted symlinked home: %v", err)
	}
}

// I7: the template must not opt unattended runs into "preferred".
func TestDefaultConfigLeavesSandboxUnset(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Sandbox != "" {
		t.Fatalf("DefaultConfig().Sandbox = %q, want unset", cfg.Sandbox)
	}
	if got := cfg.EffectiveSandboxMode(true); got != SandboxRequired {
		t.Fatalf("DefaultConfig().EffectiveSandboxMode(unattended) = %q, want required", got)
	}
	if got := cfg.EffectiveSandboxMode(false); got != SandboxPreferred {
		t.Fatalf("DefaultConfig().EffectiveSandboxMode(interactive) = %q, want preferred", got)
	}
}

// YAML anchors/aliases (alias bombs) and duplicate keys are rejected.
func TestDecodeRejectsAliasesAndDuplicateKeys(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"alias", minimalValidYAML + "env_passthrough: &names [AWS_PROFILE]\nx: *names\n", "alias"},
		{"anchor only", strings.Replace(minimalValidYAML, "models:", "models: &m", 1), "anchor"},
		{"merge key", minimalValidYAML + "base: &b {a: 1}\nother:\n  <<: *b\n", "alias"},
		{"duplicate top-level key", minimalValidYAML + "sandbox: required\n", "duplicate"},
		{"duplicate nested key", strings.Replace(minimalValidYAML, "    model: anthropic/claude-sonnet-4.6\n", "    model: anthropic/claude-sonnet-4.6\n    model: other\n", 1), "duplicate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeStrict([]byte(tc.body), "test.yaml")
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.want) {
				t.Fatalf("DecodeStrict = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

// I6: unsupported versions and extra documents must be rejected before any
// mutation: no permission change, no backup, no secret written.
func TestMigrateRejectsBeforeMutation(t *testing.T) {
	skipOnWindows(t)
	for _, tc := range []struct {
		name, body, want string
	}{
		{"future version", "version: 3\napi_keys:\n  openai: sk-proj-mustnotmove00000000001\n", "version 3"},
		{"multiple documents", "provider: openai\napi_keys:\n  openai: sk-proj-mustnotmove00000000002\n---\nprovider: openrouter\n", "multiple YAML documents"},
		{"alias", "provider: openai\napi_keys: &k\n  openai: sk-proj-mustnotmove00000000003\nx: *k\n", "alias"},
		{"invalid sandbox", "provider: openai\ndefault_model: gpt-5\nsandbox: bogus\napi_keys:\n  openai: sk-proj-mustnotmove00000000004\n", "sandbox"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(privateDir(t), DirName)
			mkdirMode(t, dir, 0o755)
			writeMode(t, PathIn(dir), tc.body, 0o644)

			_, err := MigrateSecrets(dir, MigrateOptions{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("MigrateSecrets = %v, want error containing %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "mustnotmove") {
				t.Fatalf("error leaked a secret: %v", err)
			}
			got, err := os.ReadFile(PathIn(dir))
			if err != nil || string(got) != tc.body {
				t.Fatalf("config.yaml changed: %q (%v)", got, err)
			}
			if m := modeOf(t, dir).Perm(); m != 0o755 {
				t.Errorf("dir mode changed to %04o before validation", m)
			}
			if m := modeOf(t, PathIn(dir)).Perm(); m != 0o644 {
				t.Errorf("file mode changed to %04o before validation", m)
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 1 {
				t.Fatalf("migration created files before validating: %v", entries)
			}
		})
	}
}

// I1: alpha.beta and alpha_beta map to the same file and env names; they
// must get distinct destinations, and an existing credential file is never
// replaced.
func TestMigrateReservesDistinctDestinations(t *testing.T) {
	const body = `connections:
  alpha.beta:
    provider: openai
    api_key: sk-proj-alphadotbeta0000000000001
  alpha_beta:
    provider: openai
    api_key: sk-proj-alphaunderbeta00000000002
models:
  primary:
    connection: alpha_beta
    model: gpt-5
`
	t.Run("files", func(t *testing.T) {
		dir := filepath.Join(privateDir(t), DirName)
		mkdirMode(t, dir, 0o700)
		writeMode(t, PathIn(dir), body, 0o600)
		secretsDir := SecretsDirIn(dir)
		mkdirMode(t, secretsDir, 0o700)
		existing := filepath.Join(secretsDir, "alpha_beta_api_key")
		writeMode(t, existing, "live-credential-do-not-touch\n", 0o600)

		report, err := MigrateSecrets(dir, MigrateOptions{})
		if err != nil {
			t.Fatalf("MigrateSecrets: %v", err)
		}
		if got, _ := os.ReadFile(existing); string(got) != "live-credential-do-not-touch\n" {
			t.Fatalf("existing credential overwritten: %q", got)
		}
		cfg, err := LoadFromDir(dir)
		if err != nil {
			t.Fatalf("LoadFromDir: %v", err)
		}
		a := readFileRef(t, cfg.Connections["alpha.beta"].APIKey)
		b := readFileRef(t, cfg.Connections["alpha_beta"].APIKey)
		if a != "sk-proj-alphadotbeta0000000000001" || b != "sk-proj-alphaunderbeta00000000002" {
			t.Fatalf("secrets crossed: alpha.beta=%q alpha_beta=%q", a, b)
		}
		if summary := report.FormatSummary(); strings.Contains(summary, "sk-proj-alpha") {
			t.Fatalf("summary leaked a secret:\n%s", summary)
		}
	})
	t.Run("env", func(t *testing.T) {
		dir := filepath.Join(privateDir(t), DirName)
		mkdirMode(t, dir, 0o700)
		writeMode(t, PathIn(dir), body, 0o600)
		report, err := MigrateSecrets(dir, MigrateOptions{UseEnv: true})
		if err != nil {
			t.Fatalf("MigrateSecrets --env: %v", err)
		}
		seen := map[string]string{}
		for _, m := range report.MovedSecrets {
			if prev, dup := seen[m.EnvVar]; dup {
				t.Fatalf("%s and %s share env var %s", prev, m.Field, m.EnvVar)
			}
			seen[m.EnvVar] = m.Field
		}
		if len(seen) != 2 {
			t.Fatalf("moved secrets = %+v, want two env vars", report.MovedSecrets)
		}
	})
}

// I1: a failure after the backup must say where the backup is and what was
// and was not written, and leave config.yaml untouched.
func TestMigrateFailureAfterBackupReports(t *testing.T) {
	skipOnWindows(t)
	dir := filepath.Join(privateDir(t), DirName)
	mkdirMode(t, dir, 0o700)
	const body = "provider: openai\ndefault_model: gpt-5\napi_keys:\n  openai: sk-proj-failafterbackup0000000001\n"
	writeMode(t, PathIn(dir), body, 0o600)
	// A regular file where the secrets directory belongs.
	writeMode(t, SecretsDirIn(dir), "not a directory", 0o600)

	report, err := MigrateSecrets(dir, MigrateOptions{})
	if err == nil {
		t.Fatal("MigrateSecrets succeeded with a file in place of the secrets dir")
	}
	if report.BackupPath == "" || !strings.Contains(err.Error(), report.BackupPath) {
		t.Fatalf("error %q does not name the backup %q", err, report.BackupPath)
	}
	if !strings.Contains(err.Error(), "config.yaml was not changed") {
		t.Fatalf("error %q does not say config.yaml was left alone", err)
	}
	if strings.Contains(err.Error(), "failafterbackup") {
		t.Fatalf("error leaked a secret: %v", err)
	}
	if got, _ := os.ReadFile(PathIn(dir)); string(got) != body {
		t.Fatalf("config.yaml changed after a failed migration: %q", got)
	}
}

// I6: a v1 file without a security block resolves like explicit legacy
// "reasonable": remote.read is pinned, and the pin survives at version 2.
func TestMigrateImplicitV1SecurityIsPinned(t *testing.T) {
	const base = "provider: openai\ndefault_model: gpt-5\napi_keys:\n  openai: sk-proj-implicitsecurity00000001\n"
	migrate := func(t *testing.T, body string) *Config {
		dir := filepath.Join(privateDir(t), DirName)
		mkdirMode(t, dir, 0o700)
		writeMode(t, PathIn(dir), body, 0o600)
		if _, err := MigrateSecrets(dir, MigrateOptions{UseEnv: true}); err != nil {
			t.Fatalf("MigrateSecrets: %v", err)
		}
		cfg, err := LoadFromDir(dir)
		if err != nil {
			t.Fatalf("LoadFromDir: %v", err)
		}
		return cfg
	}
	implicit := migrate(t, base)
	explicit := migrate(t, base+"security:\n  profile: reasonable\n")

	ip, err := implicit.EffectiveSecurity()
	if err != nil {
		t.Fatal(err)
	}
	ep, err := explicit.EffectiveSecurity()
	if err != nil {
		t.Fatal(err)
	}
	if ip.Decision(securitypolicy.SettingRemoteRead) != ep.Decision(securitypolicy.SettingRemoteRead) {
		t.Fatalf("implicit remote.read = %q, explicit reasonable = %q", ip.Decision(securitypolicy.SettingRemoteRead), ep.Decision(securitypolicy.SettingRemoteRead))
	}
	if ip.Decision(securitypolicy.SettingRemoteRead) == securitypolicy.DecisionAllow {
		t.Fatal("implicit v1 security migrated to remote.read: allow")
	}
	if implicit.Security == nil || implicit.Security.Version != securitypolicy.SchemaVersion {
		t.Fatalf("migrated selection = %+v, want explicit version %d", implicit.Security, securitypolicy.SchemaVersion)
	}
	if _, pinned := implicit.Security.Overrides[securitypolicy.SettingRemoteRead]; !pinned {
		t.Fatalf("remote.read pin not persisted: %+v", implicit.Security.Overrides)
	}
	if ip.Hash != ep.Hash {
		t.Fatalf("implicit and explicit legacy reasonable resolve differently (%s vs %s)", ip.Hash, ep.Hash)
	}
}

// M1: an advisor that explicitly inherits primary keeps using primary, and
// every dropped v1 setting is named in the summary.
func TestMigratePreservesAdvisorIntentAndListsDropped(t *testing.T) {
	const body = `connections:
  openrouter:
    provider: openrouter
    api_key: env://OPENROUTER_API_KEY
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
  safety_judge:
    connection: openrouter
    model: openai/gpt-4.1-mini
  safety_advisor:
    inherit: primary
max_tokens: 4096
max_iterations: 25
log_level: info
allowed_commands: [df]
routing_enabled: true
routing_mode: auto_within_policy
routing_min_confidence: 0.6
approved_models: [openrouter/x]
favorite_models: [openrouter/y]
memory_capture: declarations
memory_dir: /tmp/mem
state_db_path: /tmp/state.db
debug_prompt_dumps: true
prompt_dump_dir: /tmp/dumps
prompt_dump_retention_days: 3
setup_agent_mode: guided
web_search:
  enabled: true
recovery:
  roots: [/srv]
capability_policy:
  script_write_dir: /tmp/scripts
`
	dir := filepath.Join(privateDir(t), DirName)
	mkdirMode(t, dir, 0o700)
	writeMode(t, PathIn(dir), body, 0o600)
	report, err := MigrateSecrets(dir, MigrateOptions{})
	if err != nil {
		t.Fatalf("MigrateSecrets: %v", err)
	}
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir: %v", err)
	}
	fast, err := cfg.ResolveModel(provider.Fast)
	if err != nil {
		t.Fatal(err)
	}
	if !fast.Fallback || fast.ModelID != "anthropic/claude-sonnet-4.6" {
		t.Fatalf("fast = %+v, want fallback to primary (advisor inherited primary)", fast)
	}
	summary := report.FormatSummary()
	for _, key := range []string{
		"max_tokens", "max_iterations", "log_level", "allowed_commands",
		"routing_enabled", "routing_mode", "routing_min_confidence",
		"approved_models", "favorite_models", "memory_capture", "memory_dir",
		"state_db_path", "debug_prompt_dumps", "prompt_dump_dir",
		"prompt_dump_retention_days", "setup_agent_mode", "web_search",
		"recovery", "capability_policy.script_write_dir",
	} {
		if !strings.Contains(summary, key) {
			t.Errorf("summary does not mention dropped setting %s:\n%s", key, summary)
		}
	}
}

func readFileRef(t *testing.T, ref SecretRef) string {
	t.Helper()
	p, ok := strings.CutPrefix(string(ref), "file://")
	if !ok {
		t.Fatalf("%q is not a file:// ref", ref)
	}
	data, err := os.ReadFile(filepath.FromSlash(p))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimRight(string(data), "\r\n")
}

// I4: env_passthrough is judged by internal/proc alone. Daemon selectors and
// proxies are allowed for Tier B with a warning the UI can show.
func TestEnvPassthroughDelegatesToProc(t *testing.T) {
	y := minimalValidYAML + "env_passthrough:\n  - DOCKER_HOST\n  - SSH_AUTH_SOCK\n  - HTTPS_PROXY\n  - AWS_PROFILE\n"
	cfg, err := LoadFromDir(writeSecureConfig(t, y))
	if err != nil {
		t.Fatalf("LoadFromDir: %v", err)
	}
	warnings := strings.Join(cfg.EnvPassthroughWarnings(), "\n")
	for _, name := range []string{"DOCKER_HOST", "SSH_AUTH_SOCK", "HTTPS_PROXY"} {
		if !strings.Contains(warnings, name+":") {
			t.Errorf("warnings %q missing %s", warnings, name)
		}
	}
	if strings.Contains(warnings, "AWS_PROFILE") {
		t.Errorf("AWS_PROFILE should not warn: %q", warnings)
	}

	_, err = LoadFromDir(writeSecureConfig(t, minimalValidYAML+"env_passthrough:\n  - LD_PRELOAD\n  - PYTHONPATH\n"))
	if err == nil || !errors.Is(err, proc.ErrPassthroughDenied) {
		t.Fatalf("LoadFromDir(LD_PRELOAD, PYTHONPATH) = %v, want proc.ErrPassthroughDenied", err)
	}
	for _, want := range []string{"LD_PRELOAD", "PYTHONPATH", "remove these entries from env_passthrough"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "\n") {
		t.Errorf("error spans several lines: %q", err)
	}
}

// M2: EffectiveSecurity is the single accessor and always reflects the
// current Security selection.
func TestEffectiveSecurityTracksSelection(t *testing.T) {
	cfg, err := LoadFromDir(writeSecureConfig(t, minimalValidYAML))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Security = &securitypolicy.Selection{Version: securitypolicy.SchemaVersion, Profile: securitypolicy.ProfileExtraStrict}
	p, err := cfg.EffectiveSecurity()
	if err != nil || p.Profile != securitypolicy.ProfileExtraStrict {
		t.Fatalf("EffectiveSecurity after change = (%q, %v), want extra_strict", p.Profile, err)
	}
}

// I6: the normal loader also rejects unsupported versions and extra
// documents.
func TestLoadRejectsUnsupportedVersionAndExtraDocuments(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"future version", strings.Replace(minimalValidYAML, "version: 2\nconnections", "version: 3\nconnections", 1), "unsupported config schema version 3"},
		{"extra document", minimalValidYAML + "---\nversion: 2\n", "multiple YAML documents"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadFromDir(writeSecureConfig(t, tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadFromDir = %v, want error containing %q", err, tc.want)
			}
		})
	}
}
