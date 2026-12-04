// Tests lenient config loading for repair, file hashing, and conflict-checked saves with backups.

package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

func TestLoadForRepairCodexLeftover(t *testing.T) {
	dir := writeSecureConfig(t, `version: 2
connections:
  c:
    provider: gemini
    api_key: env://GEMINI_API_KEY
models:
  primary:
    connection: c
    model: gemini-2.5-pro
security:
  version: 2
  profile: reasonable
`)
	cfg, problems, err := LoadForRepair(dir)
	if err != nil {
		t.Fatalf("LoadForRepair() error = %v, want nil", err)
	}
	if cfg == nil {
		t.Fatal("LoadForRepair() returned nil cfg, want non-nil")
	}
	if got := cfg.Connections["c"].Provider; got != "gemini" {
		t.Fatalf("Connections[c].Provider = %q, want %q", got, "gemini")
	}
	if len(problems) != 1 {
		t.Fatalf("len(problems) = %d (%q), want 1", len(problems), problems)
	}
	if !strings.Contains(problems[0], "provider") {
		t.Fatalf("problems[0] = %q, want it to contain %q", problems[0], "provider")
	}
	if strings.Contains(problems[0], cfg.SourcePath()) || strings.Contains(problems[0], PathIn(dir)) {
		t.Fatalf("problems[0] = %q, should strip path prefix", problems[0])
	}
}

func TestLoadForRepairMissingKey(t *testing.T) {
	dir := writeSecureConfig(t, `version: 2
connections:
  anthropic:
    provider: anthropic
models:
  primary:
    connection: anthropic
    model: claude-sonnet-4-6
security:
  version: 2
  profile: reasonable
`)
	cfg, problems, err := LoadForRepair(dir)
	if err != nil {
		t.Fatalf("LoadForRepair() error = %v, want nil", err)
	}
	if cfg == nil {
		t.Fatal("LoadForRepair() returned nil cfg, want non-nil")
	}
	if len(problems) != 1 {
		t.Fatalf("len(problems) = %d (%q), want 1", len(problems), problems)
	}
	if !strings.Contains(problems[0], "api_key") {
		t.Fatalf("problems[0] = %q, want it to contain %q", problems[0], "api_key")
	}
	if strings.Contains(problems[0], cfg.SourcePath()) || strings.Contains(problems[0], PathIn(dir)) {
		t.Fatalf("problems[0] = %q, should strip path prefix", problems[0])
	}
}

func TestLoadForRepairBadYAML(t *testing.T) {
	dir := writeSecureConfig(t, "models: [\n")
	cfg, problems, err := LoadForRepair(dir)
	if cfg != nil {
		t.Fatalf("LoadForRepair() cfg = %+v, want nil", cfg)
	}
	if len(problems) != 0 {
		t.Fatalf("LoadForRepair() problems = %q, want empty", problems)
	}
	if err == nil {
		t.Fatal("LoadForRepair() error = nil, want YAML parse error")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "line") {
		t.Fatalf("LoadForRepair() error = %q, want mention of line", err.Error())
	}
}

func TestLoadForRepairMissingConfig(t *testing.T) {
	dir := filepath.Join(t.TempDir(), DirName)
	cfg, problems, err := LoadForRepair(dir)
	if cfg != nil || len(problems) != 0 || !errors.Is(err, ErrNoConfig) {
		t.Fatalf("LoadForRepair(missing) = (%v, %v, %v), want (nil, nil, ErrNoConfig)", cfg, problems, err)
	}
}

func TestFileHashMissing(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), DirName)
	hash, err := FileHash(missingDir)
	if err != nil || hash != "" {
		t.Fatalf("FileHash(missingDir) = (%q, %v), want (\"\", nil)", hash, err)
	}

	emptyDir := filepath.Join(t.TempDir(), DirName)
	if err := os.MkdirAll(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hash, err = FileHash(emptyDir)
	if err != nil || hash != "" {
		t.Fatalf("FileHash(emptyDir) = (%q, %v), want (\"\", nil)", hash, err)
	}
}

func validTestConfig(profile securitypolicy.Profile) *Config {
	return &Config{
		Version: SchemaVersion,
		Connections: map[string]Connection{
			"openrouter": {
				Name:     "OpenRouter",
				Provider: "openrouter",
				APIKey:   "env://OPENROUTER_API_KEY",
			},
		},
		Models: ModelsConfig{
			Primary: ModelBinding{
				Connection: "openrouter",
				Model:      "anthropic/claude-sonnet-4.6",
			},
		},
		Security: &securitypolicy.Selection{
			Version: securitypolicy.SchemaVersion,
			Profile: profile,
		},
		Sandbox: SandboxPreferred,
	}
}

func TestSaveWithBackupWritesBackup(t *testing.T) {
	dir := writeSecureConfig(t, minimalValidYAML)
	oldBytes, err := os.ReadFile(PathIn(dir))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := FileHash(dir)
	if err != nil || hash == "" {
		t.Fatalf("FileHash() = (%q, %v), want non-empty hash", hash, err)
	}

	next := validTestConfig(securitypolicy.ProfileExtraStrict)
	now := time.Date(2026, 12, 2, 10, 4, 5, 0, time.FixedZone("EST", -5*3600))
	backupPath, err := SaveWithBackup(dir, next, hash, now)
	if err != nil {
		t.Fatalf("SaveWithBackup() error = %v", err)
	}
	wantName := "config.yaml.bak-20261202-150405"
	if got := filepath.Base(backupPath); got != wantName {
		t.Fatalf("backup filename = %q, want %q", got, wantName)
	}
	bakBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(bakBytes) != string(oldBytes) {
		t.Fatalf("backup content mismatch:\ngot:\n%s\nwant:\n%s", bakBytes, oldBytes)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(backupPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode = %04o, want 0600", fi.Mode().Perm())
		}
	}

	loaded, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir() after save error = %v", err)
	}
	if loaded.Security == nil || loaded.Security.Profile != securitypolicy.ProfileExtraStrict {
		t.Fatalf("loaded profile = %+v, want %q", loaded.Security, securitypolicy.ProfileExtraStrict)
	}
}

func TestSaveWithBackupDetectsConflict(t *testing.T) {
	dir := writeSecureConfig(t, minimalValidYAML)
	hash, err := FileHash(dir)
	if err != nil || hash == "" {
		t.Fatalf("FileHash() = (%q, %v), want non-empty hash", hash, err)
	}

	rewritten := strings.Replace(minimalValidYAML, "sandbox: preferred", "sandbox: required", 1)
	if err := os.WriteFile(PathIn(dir), []byte(rewritten), 0o600); err != nil {
		t.Fatal(err)
	}

	next := validTestConfig(securitypolicy.ProfileExtraStrict)
	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	backupPath, err := SaveWithBackup(dir, next, hash, now)
	if !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("SaveWithBackup() error = %v, want ErrConfigChanged", err)
	}
	if backupPath != "" {
		t.Fatalf("SaveWithBackup() backupPath = %q, want empty on conflict", backupPath)
	}

	afterBytes, err := os.ReadFile(PathIn(dir))
	if err != nil {
		t.Fatal(err)
	}
	if string(afterBytes) != rewritten {
		t.Fatalf("config.yaml changed after conflict:\ngot:\n%s\nwant:\n%s", afterBytes, rewritten)
	}
	if _, err := os.Stat(filepath.Join(dir, "config.yaml.bak-20261202-150405")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup file should not be created on conflict (stat err = %v)", err)
	}
}

func TestSaveWithBackupNoExistingFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), DirName)
	hash, err := FileHash(dir)
	if err != nil || hash != "" {
		t.Fatalf("FileHash() = (%q, %v), want (\"\", nil)", hash, err)
	}

	cfg := validTestConfig(securitypolicy.ProfileReasonable)
	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	backupPath, err := SaveWithBackup(dir, cfg, hash, now)
	if err != nil {
		t.Fatalf("SaveWithBackup() error = %v", err)
	}
	if backupPath != "" {
		t.Fatalf("backupPath = %q, want empty when no existing file", backupPath)
	}

	loaded, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir() error = %v", err)
	}
	if loaded.Models.Primary.Model != "anthropic/claude-sonnet-4.6" {
		t.Fatalf("loaded primary model = %q, want anthropic/claude-sonnet-4.6", loaded.Models.Primary.Model)
	}
}

func TestSaveWithBackupCollisionFails(t *testing.T) {
	dir := writeSecureConfig(t, minimalValidYAML)
	hash, err := FileHash(dir)
	if err != nil || hash == "" {
		t.Fatalf("FileHash() = (%q, %v), want non-empty hash", hash, err)
	}

	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	existingBak := filepath.Join(dir, "config.yaml.bak-20261202-150405")
	const sentinel = "do-not-overwrite\n"
	if err := os.WriteFile(existingBak, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}

	next := validTestConfig(securitypolicy.ProfileExtraStrict)
	backupPath, err := SaveWithBackup(dir, next, hash, now)
	if err == nil {
		t.Fatalf("SaveWithBackup() error = nil, want error on backup collision (backupPath=%q)", backupPath)
	}
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("SaveWithBackup() error = %v, want os.ErrExist", err)
	}

	gotBak, err := os.ReadFile(existingBak)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBak) != sentinel {
		t.Fatalf("existing backup was overwritten: got %q, want %q", gotBak, sentinel)
	}
	gotCfg, err := os.ReadFile(PathIn(dir))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCfg) != minimalValidYAML {
		t.Fatalf("config.yaml changed after backup collision:\ngot:\n%s", gotCfg)
	}
}
