package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/config"
)

// privateTempBase returns a fresh directory whose whole ancestor chain is
// private, as config requires. The system temp dir qualifies on macOS; on
// Linux /tmp is shared and sticky, so fall back to a throwaway directory in
// the user's home (never ~/.cvkeharness itself), removed afterwards.
func privateTempBase(t *testing.T) string {
	t.Helper()
	if base := t.TempDir(); chainIsPrivate(base) {
		return base
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no private temp location: %v", err)
	}
	base, err := os.MkdirTemp(userHome, ".cvkeharness-cmdtest-")
	if err != nil {
		t.Skipf("no private temp location: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if !chainIsPrivate(base) {
		t.Skipf("neither %s nor the home directory has a private ancestor chain", os.TempDir())
	}
	return base
}

func setupCmdHome(t *testing.T) (home string, cfgDir string) {
	t.Helper()
	home = privateTempBase(t)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	cfgDir = filepath.Join(home, config.DirName)
	return home, cfgDir
}

func runRootCmd(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errBuf)
	rootCmd.SetArgs(args)
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})
	code := Execute()
	return code, out.String(), errBuf.String()
}

func TestConfigPathCommand(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	code, out, errOut := runRootCmd(t, "config", "path")
	if code != 0 {
		t.Fatalf("config path exited %d, stderr: %s", code, errOut)
	}
	want := config.PathIn(cfgDir)
	if strings.TrimSpace(out) != want {
		t.Fatalf("config path = %q, want %q", strings.TrimSpace(out), want)
	}
}

func TestConfigShowCommand(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rawYAML := `version: 2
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
  version: 1
  profile: llm_judge
sandbox: preferred
`
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(rawYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	// Even if the env var is set, config show must never resolve or print its secret value.
	t.Setenv("OPENROUTER_API_KEY", "sk-or-v1-mustneverappearincmdshow0001")

	code, out, errOut := runRootCmd(t, "config", "show")
	if code != 0 {
		t.Fatalf("config show exited %d, stderr: %s", code, errOut)
	}
	if strings.Contains(out, "mustneverappearincmdshow") || strings.Contains(errOut, "mustneverappearincmdshow") {
		t.Fatalf("config show leaked env secret value!")
	}
	if !strings.Contains(out, "env://OPENROUTER_API_KEY") {
		t.Fatalf("config show output missing secret_ref:\n%s", out)
	}
	if !strings.Contains(errOut, "llm_judge") {
		t.Fatalf("expected security deprecation warning on stderr, got:\n%s", errOut)
	}
}

func TestConfigMigrateSecretsCommand(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	v1YAML := `provider: openrouter
default_model: anthropic/claude-sonnet-4.6
api_keys:
  openrouter: sk-or-v1-climigratesecret999999999
  tavily: tvly-climigratetavily999999999
security:
  version: 1
  profile: llm_judge
`
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(v1YAML), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runRootCmd(t, "config", "migrate-secrets")
	if code != 0 {
		t.Fatalf("config migrate-secrets exited %d, stderr: %s", code, errOut)
	}
	if strings.Contains(out, "climigratesecret") || strings.Contains(out, "climigratetavily") {
		t.Fatalf("migrate-secrets leaked secret value in stdout:\n%s", out)
	}
	if !strings.Contains(out, "file://") || !strings.Contains(out, "Backup:") {
		t.Fatalf("migrate-secrets stdout missing expected summary:\n%s", out)
	}

	// Second run is idempotent.
	code2, out2, errOut2 := runRootCmd(t, "config", "migrate-secrets")
	if code2 != 0 {
		t.Fatalf("second migrate-secrets exited %d, stderr: %s", code2, errOut2)
	}
	if !strings.Contains(strings.ToLower(out2), "already migrated") {
		t.Fatalf("expected idempotent message on second run, got:\n%s", out2)
	}
}

func TestConfigMigrateSecretsEnvFlagCommand(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	v1YAML := `provider: openai
default_model: gpt-5
api_keys:
  openai: sk-proj-clienvflagsecret999999999
`
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(v1YAML), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runRootCmd(t, "config", "migrate-secrets", "--env")
	t.Cleanup(func() {
		if cfgCmd, _, err := rootCmd.Find([]string{"config", "migrate-secrets"}); err == nil && cfgCmd != nil {
			_ = cfgCmd.Flags().Set("env", "false")
		}
	})
	if code != 0 {
		t.Fatalf("config migrate-secrets --env exited %d, stderr: %s", code, errOut)
	}
	if strings.Contains(out, "clienvflagsecret") {
		t.Fatalf("migrate-secrets --env leaked secret:\n%s", out)
	}
	if !strings.Contains(out, "env://OPENAI_API_KEY") {
		t.Fatalf("migrate-secrets --env output missing env:// ref:\n%s", out)
	}
}

func TestConfigShowHidesExecArgumentsAndWarnsOnPassthrough(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rawYAML := `version: 2
connections:
  vault:
    provider: openai
    api_key: exec:///usr/local/bin/vault-helper?arg=read&arg=opaque-cmdshow-token-0123456789
models:
  primary:
    connection: vault
    model: gpt-5
env_passthrough:
  - DOCKER_HOST
`
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(rawYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runRootCmd(t, "config", "show")
	if code != 0 {
		t.Fatalf("config show exited %d, stderr: %s", code, errOut)
	}
	if strings.Contains(out+errOut, "opaque-cmdshow-token") {
		t.Fatalf("config show printed an exec argument:\n%s", out)
	}
	if !strings.Contains(out, "vault-helper") {
		t.Fatalf("config show should still name the helper:\n%s", out)
	}
	if !strings.Contains(errOut, "DOCKER_HOST") {
		t.Fatalf("config show should warn about DOCKER_HOST passthrough, stderr:\n%s", errOut)
	}
}
