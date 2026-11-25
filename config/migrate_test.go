package config

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

const realisticV1Fixture = `connections:
  openrouter:
    name: OpenRouter Prod
    provider: openrouter
    api_key: sk-or-v1-fixturesecretopenrouter000001
  work-openai:
    name: Work OpenAI
    provider: openai
    base_url: https://api.openai.com/v1
    api_key: sk-proj-fixturesecretopenai000002
  codex-cli:
    name: Codex Login
    provider: codex
    auth_file: /tmp/codex-auth.json
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
  safety_judge:
    connection: work-openai
    model: gpt-4.1-mini
  safety_advisor:
    connection: openrouter
    model: google/gemini-2.5-flash
  classifier:
    inherit: safety_judge
  verifier:
    inherit: execution
  planning:
    inherit: primary
  execution:
    inherit: primary
  curation:
    inherit: primary
api_keys:
  tavily: tvly-fixturesecrettavily000003
max_tokens: 4096
max_iterations: 25
log_level: info
allowed_commands:
  - df
  - ps
routing_enabled: true
routing_mode: auto_within_policy
memory_capture: declarations
security:
  version: 1
  profile: llm_judge
  overrides:
    network.outbound: llm_review
`

func TestMigrateSecretsFileModeAndIdempotency(t *testing.T) {
	dir := filepath.Join(t.TempDir(), DirName)
	// Simulate v1's loose 0755 dir and 0644 config file.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := PathIn(dir)
	if err := os.WriteFile(cfgPath, []byte(realisticV1Fixture), 0o644); err != nil {
		t.Fatal(err)
	}

	report, err := MigrateSecrets(dir, MigrateOptions{UseEnv: false})
	if err != nil {
		t.Fatalf("MigrateSecrets error: %v", err)
	}
	if report.AlreadyMigrated {
		t.Fatal("expected AlreadyMigrated=false on first run")
	}
	if report.BackupPath == "" {
		t.Fatal("expected non-empty BackupPath")
	}
	if _, err := os.Stat(report.BackupPath); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(report.BackupPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("backup perms = %v (err %v), want 0600", fi.Mode().Perm(), err)
		}
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("dir perms = %v (err %v), want 0700", fi.Mode().Perm(), err)
		}
		if fi, err := os.Stat(cfgPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("config perms = %v (err %v), want 0600", fi.Mode().Perm(), err)
		}
	}

	// Report summary must NEVER contain raw secret values.
	summary := report.FormatSummary()
	for _, rawSecret := range []string{
		"sk-or-v1-fixturesecretopenrouter000001",
		"sk-proj-fixturesecretopenai000002",
		"tvly-fixturesecrettavily000003",
	} {
		if strings.Contains(summary, rawSecret) {
			t.Fatalf("migration summary leaked secret %q:\n%s", rawSecret, summary)
		}
	}

	// Migrated config must load strictly under v2 rules.
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir after migration failed: %v", err)
	}

	// Models collapsed from 8 roles to Primary + Fast (picked safety_advisor).
	primary, err := cfg.ResolveModel(provider.Primary)
	if err != nil {
		t.Fatal(err)
	}
	if primary.ConnectionID != "openrouter" || primary.ModelID != "anthropic/claude-sonnet-4.6" {
		t.Fatalf("primary = %+v", primary)
	}
	fast, err := cfg.ResolveModel(provider.Fast)
	if err != nil {
		t.Fatal(err)
	}
	if fast.Fallback || fast.ConnectionID != "openrouter" || fast.ModelID != "google/gemini-2.5-flash" {
		t.Fatalf("fast = %+v, want safety_advisor model", fast)
	}

	// Security migrated from llm_judge -> llm_advisor with llm_review -> ask.
	if mustPolicy(t, cfg).Profile != securitypolicy.ProfileLLMAdvisor {
		t.Fatalf("migrated profile = %q, want llm_advisor", mustPolicy(t, cfg).Profile)
	}
	if mustPolicy(t, cfg).Decision(securitypolicy.SettingNetworkAccess) != securitypolicy.DecisionAsk {
		t.Fatalf("migrated network.outbound = %q, want ask", mustPolicy(t, cfg).Decision(securitypolicy.SettingNetworkAccess))
	}
	if len(report.SecurityNotices) == 0 {
		t.Fatal("expected security deprecation notices in report")
	}

	// All moved secrets resolve back to their original values via file://.
	r := cfg.SecretResolver()
	orVal, err := r.Resolve(context.Background(), cfg.Connections["openrouter"].APIKey)
	if err != nil || orVal != "sk-or-v1-fixturesecretopenrouter000001" {
		t.Fatalf("resolved openrouter key = (%q, %v)", orVal, err)
	}
	oaVal, err := r.Resolve(context.Background(), cfg.Connections["work-openai"].APIKey)
	if err != nil || oaVal != "sk-proj-fixturesecretopenai000002" {
		t.Fatalf("resolved work-openai key = (%q, %v)", oaVal, err)
	}
	tvVal, err := r.Resolve(context.Background(), cfg.Tools.TavilyAPIKey)
	if err != nil || tvVal != "tvly-fixturesecrettavily000003" {
		t.Fatalf("resolved tavily key = (%q, %v)", tvVal, err)
	}
	// Codex auth_file converted to file:// ref.
	if !strings.HasPrefix(string(cfg.Connections["codex-cli"].AuthFile), "file:///") {
		t.Fatalf("codex auth_file = %q, want file:/// ref", cfg.Connections["codex-cli"].AuthFile)
	}

	// Idempotency: second run makes no changes and creates no extra backup.
	beforeBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	report2, err := MigrateSecrets(dir, MigrateOptions{UseEnv: false})
	if err != nil {
		t.Fatalf("second MigrateSecrets error: %v", err)
	}
	if !report2.AlreadyMigrated {
		t.Fatalf("expected AlreadyMigrated=true on second run, got report: %+v", report2)
	}
	if report2.BackupPath != "" {
		t.Fatalf("second run should not create backup, got %q", report2.BackupPath)
	}
	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(beforeBytes) != string(afterBytes) {
		t.Fatal("second migration modified config.yaml")
	}
}

func TestMigrateSecretsEnvModeAndLegacyFlatV1(t *testing.T) {
	legacyFlatV1 := `provider: openrouter
default_model: anthropic/claude-sonnet-4.6
safety_mode: user_confirm_all
api_keys:
  openrouter: sk-or-v1-flatlegacykey000001
  tavily: tvly-flatlegacytavily000002
`
	dir := filepath.Join(t.TempDir(), DirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PathIn(dir), []byte(legacyFlatV1), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := MigrateSecrets(dir, MigrateOptions{UseEnv: true})
	if err != nil {
		t.Fatalf("MigrateSecrets(--env) error: %v", err)
	}
	if len(report.MovedSecrets) != 2 {
		t.Fatalf("MovedSecrets = %+v, want 2", report.MovedSecrets)
	}

	// No secrets directory should have been created in --env mode.
	if _, err := os.Stat(SecretsDirIn(dir)); !os.IsNotExist(err) {
		t.Fatalf("secrets dir should not be created in --env mode (err=%v)", err)
	}

	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir after --env migration failed: %v", err)
	}
	if cfg.Connections["openrouter"].APIKey != "env://OPENROUTER_API_KEY" {
		t.Fatalf("openrouter api_key = %q, want env://OPENROUTER_API_KEY", cfg.Connections["openrouter"].APIKey)
	}
	if cfg.Tools.TavilyAPIKey != "env://TAVILY_API_KEY" {
		t.Fatalf("tavily_api_key = %q, want env://TAVILY_API_KEY", cfg.Tools.TavilyAPIKey)
	}
	if mustPolicy(t, cfg).Profile != securitypolicy.ProfileExtraStrict {
		t.Fatalf("profile = %q, want extra_strict from user_confirm_all", mustPolicy(t, cfg).Profile)
	}
	if mustPolicy(t, cfg).Decision(securitypolicy.SettingReadCommands) != securitypolicy.DecisionAsk {
		t.Fatalf("user_confirm_all should keep commands.read=ask, got %q", mustPolicy(t, cfg).Decision(securitypolicy.SettingReadCommands))
	}
	// Fast should fall back to Primary since no separate advisor/judge model was set.
	fast, err := cfg.ResolveModel(provider.Fast)
	if err != nil || !fast.Fallback {
		t.Fatalf("expected Fast->Primary fallback, got (%+v, %v)", fast, err)
	}
}

func TestMigrateSecretsUnrestrictedBecomesMinimal(t *testing.T) {
	legacy := `provider: openrouter
default_model: anthropic/claude-sonnet-4.6
safety_mode: unrestricted
api_keys:
  openrouter: sk-or-v1-unrestrictedfixture00001
`
	dir := filepath.Join(t.TempDir(), DirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PathIn(dir), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := MigrateSecrets(dir, MigrateOptions{UseEnv: true})
	if err != nil {
		t.Fatalf("MigrateSecrets error: %v", err)
	}
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir error: %v", err)
	}
	if mustPolicy(t, cfg).Profile != securitypolicy.ProfileMinimal {
		t.Fatalf("profile = %q, want minimal (yolo removed in v2)", mustPolicy(t, cfg).Profile)
	}
	if len(report.SecurityNotices) == 0 {
		t.Fatal("expected deprecation notice for yolo -> minimal migration")
	}
}
