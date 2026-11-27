package config

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

func mustPolicy(t *testing.T, cfg *Config) securitypolicy.EffectivePolicy {
	t.Helper()
	p, err := cfg.EffectiveSecurity()
	if err != nil {
		t.Fatalf("EffectiveSecurity: %v", err)
	}
	return p
}

func writeSecureConfig(t *testing.T, yamlBody string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), DirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := PathIn(dir)
	if err := os.WriteFile(path, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

const minimalValidYAML = `version: 2
connections:
  openrouter:
    name: OpenRouter
    provider: openrouter
    api_key: env://OPENROUTER_API_KEY
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
security:
  version: 2
  profile: reasonable
sandbox: preferred
`

func TestLoadFromDirValidAndFastFallback(t *testing.T) {
	dir := writeSecureConfig(t, minimalValidYAML)
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir() error: %v", err)
	}
	if cfg.Sandbox != SandboxPreferred {
		t.Fatalf("Sandbox = %q, want %q", cfg.Sandbox, SandboxPreferred)
	}
	if mustPolicy(t, cfg).Profile != securitypolicy.ProfileReasonable {
		t.Fatalf("Policy().Profile = %q, want reasonable", mustPolicy(t, cfg).Profile)
	}

	primary, err := cfg.ResolveModel(provider.Primary)
	if err != nil {
		t.Fatalf("ResolveModel(Primary) error: %v", err)
	}
	if primary.ConnectionID != "openrouter" || primary.ModelID != "anthropic/claude-sonnet-4.6" || primary.Fallback {
		t.Fatalf("unexpected primary: %+v", primary)
	}

	// Fast unset -> falls back to Primary.
	fast, err := cfg.ResolveModel(provider.Fast)
	if err != nil {
		t.Fatalf("ResolveModel(Fast) error: %v", err)
	}
	if !fast.Fallback || fast.ConnectionID != primary.ConnectionID || fast.ModelID != primary.ModelID {
		t.Fatalf("expected Fast->Primary fallback, got: %+v", fast)
	}

	// BuildProviderBindings builds connection once when Primary and Fast share it.
	factoryCalls := 0
	bindings, err := cfg.BuildProviderBindings(context.Background(), func(_ context.Context, connID string, conn Connection) (provider.Provider, error) {
		factoryCalls++
		return stubProvider{name: connID + ":" + conn.Provider}, nil
	})
	if err != nil {
		t.Fatalf("BuildProviderBindings error: %v", err)
	}
	if factoryCalls != 1 {
		t.Fatalf("factory called %d times, want 1", factoryCalls)
	}
	if bindings.Primary.ID != "anthropic/claude-sonnet-4.6" || bindings.Fast.ID != "anthropic/claude-sonnet-4.6" {
		t.Fatalf("unexpected bindings: %+v", bindings)
	}
	if bindings.Primary.Provider.Name() != "openrouter:openrouter" || bindings.Fast.Provider != bindings.Primary.Provider {
		t.Fatalf("expected shared provider instance")
	}
}

type stubProvider struct{ name string }

func (s stubProvider) Name() string { return s.name }
func (s stubProvider) Chat(_ context.Context, _ provider.Request, _ func(provider.Event)) (provider.Response, error) {
	return provider.Response{}, nil
}

func TestPermissionChecksUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission checks are skipped on Windows")
	}

	t.Run("0644 config file refused with chmod 600", func(t *testing.T) {
		dir := writeSecureConfig(t, minimalValidYAML)
		path := PathIn(dir)
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := LoadFromDir(dir)
		if err == nil {
			t.Fatal("expected permission error for 0644 config file")
		}
		if !strings.Contains(err.Error(), "0644") || !strings.Contains(err.Error(), "chmod 600") || !strings.Contains(err.Error(), path) {
			t.Fatalf("error %q should include 0644, path, and 'chmod 600'", err.Error())
		}
	})

	t.Run("0755 config dir refused with chmod 700", func(t *testing.T) {
		dir := writeSecureConfig(t, minimalValidYAML)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := LoadFromDir(dir)
		if err == nil {
			t.Fatal("expected permission error for 0755 config dir")
		}
		if !strings.Contains(err.Error(), "0755") || !strings.Contains(err.Error(), "chmod 700") || !strings.Contains(err.Error(), dir) {
			t.Fatalf("error %q should include 0755, dir path, and 'chmod 700'", err.Error())
		}
	})

	t.Run("wrong owner on dir and file refused with chown guidance", func(t *testing.T) {
		dir := writeSecureConfig(t, minimalValidYAML)
		orig := currentUID
		currentUID = func() int { return os.Geteuid() + 1 }
		t.Cleanup(func() { currentUID = orig })

		_, err := LoadFromDir(dir)
		if err == nil || !strings.Contains(err.Error(), "owned by uid") {
			t.Fatalf("LoadFromDir with a foreign owner = %v, want owner refusal", err)
		}

		dirInfo, statErr := os.Stat(dir)
		if statErr != nil {
			t.Fatal(statErr)
		}
		err = checkPrivateDir("config directory", dir, dirInfo)
		if err == nil {
			t.Fatal("expected wrong-owner error for dir")
		}
		if !strings.Contains(err.Error(), "owned by uid") || !strings.Contains(err.Error(), "chown") {
			t.Fatalf("dir wrong-owner error %q missing owner/chown guidance", err.Error())
		}

		fi, statErr := os.Stat(PathIn(dir))
		if statErr != nil {
			t.Fatal(statErr)
		}
		err = checkConfigFileInfo(PathIn(dir), fi)
		if err == nil {
			t.Fatal("expected wrong-owner error for file")
		}
		if !strings.Contains(err.Error(), "owned by uid") || !strings.Contains(err.Error(), "chown") {
			t.Fatalf("file wrong-owner error %q missing owner/chown guidance", err.Error())
		}
	})

	t.Run("symlink config file refused", func(t *testing.T) {
		dir := writeSecureConfig(t, minimalValidYAML)
		realFile := filepath.Join(t.TempDir(), "real.yaml")
		if err := os.WriteFile(realFile, []byte(minimalValidYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := PathIn(dir)
		_ = os.Remove(cfgPath)
		if err := os.Symlink(realFile, cfgPath); err != nil {
			t.Fatal(err)
		}
		_, err := LoadFromDir(dir)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected symlink refusal, got: %v", err)
		}
	})
}

func TestStrictUnknownFieldsRejected(t *testing.T) {
	cases := []struct {
		name           string
		yaml           string
		wantSubstrings []string
	}{
		{
			name:           "top-level unknown field",
			yaml:           minimalValidYAML + "mystery_option: true\n",
			wantSubstrings: []string{"mystery_option"},
		},
		{
			// F1: v2 has no codex connection kind and no auth_file field.
			name: "codex auth_file",
			yaml: `version: 2
connections:
  main:
    provider: codex
    auth_file: env://CODEX_AUTH_TOKEN
models:
  primary:
    connection: main
    model: fixture
security:
  version: 2
  profile: reasonable
`,
			wantSubstrings: []string{"auth_file"},
		},
		{
			name: "nested unknown model role",
			yaml: `version: 2
connections:
  openrouter:
    provider: openrouter
    api_key: env://OPENROUTER_API_KEY
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
  safety_judge:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
security:
  version: 2
  profile: reasonable
`,
			wantSubstrings: []string{"safety_judge"},
		},
		{
			name: "unknown top-level fields with v1 keys",
			yaml: `first: do-not-print-plain-text
second: true
third: false
fourth: hidden
api_keys:
  openrouter: hidden
`,
			wantSubstrings: []string{`5 unknown top-level fields ("first", "second", "third")`, v1ConfigHint},
		},
		{
			name: "nested unknown connection field",
			yaml: `version: 2
connections:
  openrouter:
    provider: openrouter
    api_key: env://OPENROUTER_API_KEY
    bogus_field: 123
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
`,
			wantSubstrings: []string{"bogus_field"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeSecureConfig(t, tc.yaml)
			_, err := LoadFromDir(dir)
			if err == nil {
				t.Fatal("expected unknown-field error, got nil")
			}
			for _, forbidden := range []string{"do-not-print-plain-text", "hidden", "fourth"} {
				if strings.Contains(err.Error(), forbidden) {
					t.Errorf("error %q includes %q", err, forbidden)
				}
			}
			for _, sub := range tc.wantSubstrings {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q missing %q", err.Error(), sub)
				}
			}
		})
	}
}

func TestDecodeErrorOmitsScalarValue(t *testing.T) {
	_, err := DecodeStrict([]byte("version: opaque\n"), "test.yaml")
	if err == nil || !strings.Contains(err.Error(), "line 1: invalid YAML value type") || strings.Contains(err.Error(), "opaque") {
		t.Fatalf("DecodeStrict = %v, want a line number and no scalar value", err)
	}
}

func TestEnvScrubListAndPassthroughValidation(t *testing.T) {
	validYAML := `version: 2
connections:
  openrouter:
    provider: openrouter
    api_key: env://OPENROUTER_API_KEY
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
security:
  version: 2
  profile: reasonable
env_passthrough:
  - KUBECONFIG
  - AWS_PROFILE
tools:
  tavily_api_key: env://TAVILY_API_KEY
`
	dir := writeSecureConfig(t, validYAML)
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir error: %v", err)
	}
	got := cfg.ReferencedEnvVars()
	want := []string{"OPENROUTER_API_KEY", "TAVILY_API_KEY"}
	if !slices.Equal(got, want) {
		t.Fatalf("ReferencedEnvVars() = %v, want %v", got, want)
	}

	rejectedVars := []struct {
		name string
		env  string
		sub  string
	}{
		{"env:// secret var exact", "OPENROUTER_API_KEY", "secret"},
		{"env:// tool secret var", "TAVILY_API_KEY", "secret"},
		{"LD_PRELOAD", "LD_PRELOAD", "LD_PRELOAD"},
		{"DYLD_INSERT_LIBRARIES", "DYLD_INSERT_LIBRARIES", "DYLD_INSERT_LIBRARIES"},
		{"BASH_ENV", "BASH_ENV", "BASH_ENV"},
		{"GIT_SSH_COMMAND", "GIT_SSH_COMMAND", "GIT_SSH_COMMAND"},
		{"PATH is harness-managed", "PATH", "PATH"},
		{"TMPDIR is harness-managed", "TMPDIR", "TMPDIR"},
		{"invalid name with equals", "FOO=BAR", "env_passthrough"},
	}

	for _, tc := range rejectedVars {
		t.Run("reject "+tc.name, func(t *testing.T) {
			y := minimalValidYAML + "tools:\n  tavily_api_key: env://TAVILY_API_KEY\nenv_passthrough:\n  - " + tc.env + "\n"
			d := writeSecureConfig(t, y)
			_, err := LoadFromDir(d)
			if err == nil {
				t.Fatalf("expected rejection for env_passthrough %q", tc.env)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.sub)) {
				t.Errorf("error %q missing %q", err.Error(), tc.sub)
			}
		})
	}
}

func TestSandboxModeValidationAndDefaults(t *testing.T) {
	// Unset sandbox defaults to required for daemon, preferred for interactive.
	y := `version: 2
connections:
  openrouter:
    provider: openrouter
    api_key: env://OPENROUTER_API_KEY
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
`
	cfg, err := LoadFromDir(writeSecureConfig(t, y))
	if err != nil {
		t.Fatalf("LoadFromDir error: %v", err)
	}
	if got := cfg.EffectiveSandboxMode(true); got != SandboxRequired {
		t.Fatalf("EffectiveSandboxMode(daemon=true) = %q, want required", got)
	}
	if got := cfg.EffectiveSandboxMode(false); got != SandboxPreferred {
		t.Fatalf("EffectiveSandboxMode(daemon=false) = %q, want preferred", got)
	}

	// Explicit invalid sandbox value rejected.
	_, err = LoadFromDir(writeSecureConfig(t, y+"sandbox: disabled\n"))
	if err == nil || !strings.Contains(err.Error(), "sandbox") {
		t.Fatalf("expected sandbox validation error, got: %v", err)
	}
}

func TestLoadIgnoresRepoLocalConfig(t *testing.T) {
	// Create a fake home with no config and a repo cwd WITH a config.yaml & .env.
	fakeHome := t.TempDir()
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "config.yaml"), []byte(minimalValidYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, DirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, DirName, FileName), []byte(minimalValidYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repoDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	if _, err := Load(); err == nil {
		t.Fatal("Load() succeeded using repo-local config, must only read ~/.cvkeharness/config.yaml")
	}
}

func TestSaveToDirRoundTripAndRejectsPlaintext(t *testing.T) {
	dir := filepath.Join(t.TempDir(), DirName)
	cfg := &Config{
		Version: SchemaVersion,
		Connections: map[string]Connection{
			"openrouter": {
				Name:     "OpenRouter",
				Provider: "openrouter",
				APIKey:   "env://OPENROUTER_API_KEY",
			},
		},
		Models: ModelsConfig{
			Primary: ModelBinding{Connection: "openrouter", Model: "anthropic/claude-sonnet-4.6"},
			Fast:    ModelBinding{Connection: "openrouter", Model: "google/gemini-2.5-flash"},
		},
		Security: securitypolicy.DefaultSelection(),
		Sandbox:  SandboxRequired,
	}
	if err := cfg.SaveToDir(dir); err != nil {
		t.Fatalf("SaveToDir error: %v", err)
	}
	loaded, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir after SaveToDir error: %v", err)
	}
	fast, err := loaded.ResolveModel(provider.Fast)
	if err != nil || fast.Fallback || fast.ModelID != "google/gemini-2.5-flash" {
		t.Fatalf("loaded fast = (%+v, %v)", fast, err)
	}

	// Refuses to save plaintext API key.
	bad := cfg.Clone()
	bad.Connections["openrouter"] = Connection{
		Provider: "openrouter",
		APIKey:   "sk-or-rawplaintextmustbesavednever",
	}
	if err := bad.SaveToDir(dir); err == nil || !strings.Contains(err.Error(), "file:///abs/path") {
		t.Fatalf("expected plaintext rejection on SaveToDir, got: %v", err)
	}

	// MaskedYAML masks unvalidated plaintext keys while preserving valid secret_refs.
	masked, err := bad.MaskedYAML()
	if err != nil {
		t.Fatalf("MaskedYAML error: %v", err)
	}
	if strings.Contains(string(masked), "rawplaintextmustbesavednever") {
		t.Fatalf("MaskedYAML leaked plaintext secret:\n%s", masked)
	}
	if !strings.Contains(string(masked), "REDACTED") {
		t.Fatalf("MaskedYAML should mark invalid secret_ref as REDACTED:\n%s", masked)
	}
}

func TestCheckReady(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"primary missing", func(c *Config) { c.Models.Primary = ModelBinding{} }, "models.primary.connection and models.primary.model"},
		{"missing model", func(c *Config) { c.Models.Primary.Model = " " }, "models.primary.model"},
		{"unknown connection", func(c *Config) { c.Models.Primary.Connection = "unknown" }, "models.primary.connection"},
		{"missing key", func(c *Config) { c.Connections["main"] = Connection{Provider: "openai"} }, "connections.main.api_key"},
		{"malformed key", func(c *Config) { c.Connections["main"] = Connection{Provider: "openai", APIKey: "env://"} }, "connections.main.api_key"},
		{"codex", func(c *Config) { c.Connections["main"] = Connection{Provider: "codex"} }, `connections.main.provider: unsupported provider "codex"`},
		{"unknown kind", func(c *Config) { c.Connections["main"] = Connection{Provider: "other"} }, "connections.main.provider"},
		{"fast missing model", func(c *Config) { c.Models.Fast = ModelBinding{Connection: "main"} }, "models.fast.model"},
		{"fast missing key", func(c *Config) {
			c.Connections["fast"] = Connection{Provider: "anthropic"}
			c.Models.Fast = ModelBinding{Connection: "fast", Model: "fixture"}
		}, "connections.fast.api_key"},
		// Local providers run without a key, as onboarding offers.
		{"keyless local primary", func(c *Config) { c.Connections["main"] = Connection{Provider: "lmstudio"} }, ""},
		{"keyless local fast", func(c *Config) {
			c.Connections["fast"] = Connection{Provider: "lmstudio", BaseURL: "http://127.0.0.1:1234/v1"}
			c.Models.Fast = ModelBinding{Connection: "fast", Model: "fixture"}
		}, ""},
		{"local malformed key", func(c *Config) { c.Connections["main"] = Connection{Provider: "lmstudio", APIKey: "env://"} }, "connections.main.api_key"},
		{"valid without resolving a key", nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := DefaultConfig()
			c.Connections = map[string]Connection{"main": {Provider: "openai", APIKey: "env://CVKE_UNUSED_READINESS_KEY"}}
			c.Models.Primary = ModelBinding{Connection: "main", Model: "fixture"}
			if tt.edit != nil {
				tt.edit(c)
			}
			err := c.CheckReady()
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("CheckReady error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestUnattendedAlwaysRequiresSandbox(t *testing.T) {
	c := &Config{Sandbox: SandboxPreferred}
	if got := c.EffectiveSandboxMode(true); got != SandboxRequired {
		t.Fatalf("unattended mode = %s, want required", got)
	}
	if got := c.EffectiveSandboxMode(false); got != SandboxPreferred {
		t.Fatalf("interactive mode = %s, want preferred", got)
	}
}

func TestAnthropicConnection(t *testing.T) {
	c := DefaultConfig()
	c.Connections = map[string]Connection{
		"main": {Provider: "anthropic", APIKey: "env://CVKE_FIXTURE_ANTHROPIC_KEY"},
	}
	c.Models.Primary = ModelBinding{Connection: "main", Model: "fixture"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
