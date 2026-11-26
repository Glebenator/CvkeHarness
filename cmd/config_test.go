package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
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
  version: 2
  profile: llm_advisor
sandbox: preferred
env_passthrough: [DOCKER_HOST]
`
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(rawYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	// Even if the env var is set, config show must never resolve or print its secret value.
	t.Setenv("OPENROUTER_API_KEY", "sk-or-mustneverappearincmdshow0001")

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
	if !strings.Contains(errOut, "Warning: env_passthrough DOCKER_HOST") {
		t.Fatalf("expected env_passthrough warning on stderr, got:\n%s", errOut)
	}
}

func TestConfigInitCommand(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	path := config.PathIn(cfgDir)
	code, out, errOut := runRootCmd(t, "config", "init")
	if code != 0 || strings.TrimSpace(out) != path {
		t.Fatalf("config init exited %d, stdout: %s, stderr: %s", code, out, errOut)
	}
	if !strings.Contains(errOut, "Next: set connections.main and models.primary in this file, then run cvkeharness doctor.") {
		t.Fatalf("config init stderr: %s", errOut)
	}
	if runtime.GOOS != "windows" {
		for name, want := range map[string]os.FileMode{path: 0o600, cfgDir: 0o700} {
			fi, err := os.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got != want {
				t.Errorf("%s mode = %o, want %o", name, got, want)
			}
		}
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load after init: %v", err)
	}
	if cfg.Version != config.SchemaVersion || cfg.EffectiveSandboxMode(true) != config.SandboxRequired {
		t.Fatalf("unexpected starter config: %+v", cfg)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	code, _, errOut = runRootCmd(t, "config", "init")
	if code == 0 || !strings.Contains(errOut, "already exists") {
		t.Fatalf("second config init exited %d, stderr: %s", code, errOut)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("config init changed the existing file")
	}
}

func TestConfigShowMissingConfig(t *testing.T) {
	_, cfgDir := setupCmdHome(t)
	for _, createDir := range []bool{false, true} {
		if createDir {
			if err := os.Mkdir(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		code, _, errOut := runRootCmd(t, "config", "show")
		if code != 1 || !strings.Contains(errOut, "No configuration found. Run cvkeharness config init, then set a connection and a primary model.") {
			t.Fatalf("config show returned %d, stderr: %s", code, errOut)
		}
	}
}
