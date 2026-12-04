// Tests lenient config loading for repair, file hashing, and conflict-checked saves with backups.

package config

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/safefs"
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
	backupPath, _, err := SaveWithBackup(dir, next, hash, now)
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
	backupPath, _, err := SaveWithBackup(dir, next, hash, now)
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
	backupPath, _, err := SaveWithBackup(dir, cfg, hash, now)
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

func TestSaveWithBackupCollisionAddsSuffix(t *testing.T) {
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
	backupPath, _, err := SaveWithBackup(dir, next, hash, now)
	if err != nil {
		t.Fatalf("SaveWithBackup() error = %v", err)
	}
	if got, want := filepath.Base(backupPath), "config.yaml.bak-20261202-150405-1"; got != want {
		t.Fatalf("backup filename = %q, want %q", got, want)
	}
	bakBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(bakBytes) != minimalValidYAML {
		t.Fatalf("suffixed backup content = %q, want the old config", bakBytes)
	}
	gotBak, err := os.ReadFile(existingBak)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBak) != sentinel {
		t.Fatalf("existing backup was overwritten: got %q, want %q", gotBak, sentinel)
	}
	loaded, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir() after save error = %v", err)
	}
	if loaded.Security == nil || loaded.Security.Profile != securitypolicy.ProfileExtraStrict {
		t.Fatalf("loaded profile = %+v, want %q", loaded.Security, securitypolicy.ProfileExtraStrict)
	}
}

func TestSaveWithBackupCollisionBoundExhausted(t *testing.T) {
	dir := writeSecureConfig(t, minimalValidYAML)
	hash, err := FileHash(dir)
	if err != nil || hash == "" {
		t.Fatalf("FileHash() = (%q, %v), want non-empty hash", hash, err)
	}

	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	base := filepath.Join(dir, "config.yaml.bak-20261202-150405")
	const sentinel = "do-not-overwrite\n"
	names := []string{base}
	for i := 1; i <= 99; i++ {
		names = append(names, fmt.Sprintf("%s-%d", base, i))
	}
	for _, name := range names {
		if err := os.WriteFile(name, []byte(sentinel), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	next := validTestConfig(securitypolicy.ProfileExtraStrict)
	backupPath, _, err := SaveWithBackup(dir, next, hash, now)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("SaveWithBackup() = (%q, %v), want os.ErrExist", backupPath, err)
	}
	if backupPath != "" {
		t.Fatalf("backupPath = %q, want empty", backupPath)
	}
	for _, name := range names {
		got, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != sentinel {
			t.Fatalf("%s was overwritten: %q", filepath.Base(name), got)
		}
	}
	if _, err := os.Stat(base + "-100"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a backup past the bound was created (stat err = %v)", err)
	}
	gotCfg, err := os.ReadFile(PathIn(dir))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCfg) != minimalValidYAML {
		t.Fatalf("config.yaml changed after exhausting backup names:\ngot:\n%s", gotCfg)
	}
}

func TestSaveWithBackupTightensLooseDir(t *testing.T) {
	skipOnWindows(t)
	dir := filepath.Join(privateDir(t), DirName)
	mkdirMode(t, dir, 0o755)
	writeMode(t, PathIn(dir), minimalValidYAML, 0o600)

	hash, err := FileHash(dir)
	if err != nil || hash == "" {
		t.Fatalf("FileHash() = (%q, %v), want non-empty hash", hash, err)
	}

	next := validTestConfig(securitypolicy.ProfileExtraStrict)
	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	backupPath, _, err := SaveWithBackup(dir, next, hash, now)
	if err != nil {
		t.Fatalf("SaveWithBackup() error = %v", err)
	}
	if got := modeOf(t, dir).Perm(); got != 0o700 {
		t.Fatalf("config dir mode = %04o, want 0700", got)
	}
	if got := modeOf(t, backupPath).Perm(); got != 0o600 {
		t.Fatalf("backup mode = %04o, want 0600", got)
	}
	gotBak, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBak) != minimalValidYAML {
		t.Fatalf("backup content mismatch:\ngot:\n%s", gotBak)
	}
	loaded, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir() error = %v", err)
	}
	if loaded.Security == nil || loaded.Security.Profile != securitypolicy.ProfileExtraStrict {
		t.Fatalf("loaded profile = %+v, want extra_strict", loaded.Security)
	}
}

func TestSaveWithBackupRefusesSymlinkDir(t *testing.T) {
	base := privateDir(t)
	target := filepath.Join(base, "target")
	mkdirMode(t, target, 0o755)
	writeMode(t, PathIn(target), minimalValidYAML, 0o600)

	link := filepath.Join(base, DirName)
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}

	hash, err := FileHash(target)
	if err != nil || hash == "" {
		t.Fatalf("FileHash(target) = (%q, %v), want non-empty hash", hash, err)
	}

	next := validTestConfig(securitypolicy.ProfileExtraStrict)
	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	backupPath, _, err := SaveWithBackup(link, next, hash, now)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("SaveWithBackup(symlink) = (%q, %v), want symlink refusal", backupPath, err)
	}
	if backupPath != "" {
		t.Fatalf("SaveWithBackup(symlink) backupPath = %q, want empty", backupPath)
	}
	if runtime.GOOS != "windows" {
		if got := modeOf(t, target).Perm(); got != 0o755 {
			t.Fatalf("symlink target mode changed to %04o, want 0755", got)
		}
	}
	backups, err := filepath.Glob(filepath.Join(target, "config.yaml.bak-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 0 {
		t.Fatalf("symlink target got backup files: %v", backups)
	}
	gotCfg, err := os.ReadFile(PathIn(target))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCfg) != minimalValidYAML {
		t.Fatalf("target config.yaml changed through symlink:\ngot:\n%s", gotCfg)
	}
}

func TestSaveWithBackupRejectsInheritedACL(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS ACL test")
	}
	dir := writeSecureConfig(t, minimalValidYAML)
	if out, err := exec.Command("/bin/chmod", "+a", "everyone allow read,file_inherit", dir).CombinedOutput(); err != nil {
		t.Fatalf("add inherited ACL: %v: %s", err, out)
	}
	hash, err := FileHash(dir)
	if err != nil || hash == "" {
		t.Fatalf("FileHash() = (%q, %v), want non-empty hash", hash, err)
	}

	next := validTestConfig(securitypolicy.ProfileExtraStrict)
	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	backupPath, _, err := SaveWithBackup(dir, next, hash, now)
	if err == nil {
		t.Fatalf("SaveWithBackup() succeeded in a directory with an inherited read ACL (backupPath=%q)", backupPath)
	}
	if backupPath != "" {
		t.Fatalf("backupPath = %q, want empty on backup creation error", backupPath)
	}
	backups, err := filepath.Glob(filepath.Join(dir, "config.yaml.bak-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 0 {
		t.Fatalf("left behind ACL-exposed backup files: %v", backups)
	}
	gotCfg, err := os.ReadFile(PathIn(dir))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCfg) != minimalValidYAML {
		t.Fatalf("config.yaml changed after backup failure:\ngot:\n%s", gotCfg)
	}
}

func TestSaveWithBackupReturnsBackupOnSaveError(t *testing.T) {
	dir := filepath.Join(privateDir(t), DirName)
	if runtime.GOOS != "windows" {
		mkdirMode(t, dir, 0o755)
	} else {
		mkdirMode(t, dir, 0o700)
	}
	writeMode(t, PathIn(dir), minimalValidYAML, 0o600)

	hash, err := FileHash(dir)
	if err != nil || hash == "" {
		t.Fatalf("FileHash() = (%q, %v), want non-empty hash", hash, err)
	}

	wantErr := errors.New("simulated save failure")
	origSave := saveConfigToDir
	saveConfigToDir = func(*Config, string) ([]byte, error) { return nil, wantErr }
	t.Cleanup(func() { saveConfigToDir = origSave })

	next := validTestConfig(securitypolicy.ProfileExtraStrict)
	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	backupPath, _, err := SaveWithBackup(dir, next, hash, now)
	if !errors.Is(err, wantErr) {
		t.Fatalf("SaveWithBackup() error = %v, want %v", err, wantErr)
	}
	wantName := "config.yaml.bak-20261202-150405"
	if filepath.Base(backupPath) != wantName {
		t.Fatalf("backupPath = %q, want basename %q", backupPath, wantName)
	}
	if runtime.GOOS != "windows" {
		if got := modeOf(t, dir).Perm(); got != 0o700 {
			t.Fatalf("config dir mode = %04o, want 0700 even when SaveToDir fails", got)
		}
		if got := modeOf(t, backupPath).Perm(); got != 0o600 {
			t.Fatalf("backup mode = %04o, want 0600", got)
		}
	}
	gotBak, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(gotBak) != minimalValidYAML {
		t.Fatalf("backup content mismatch:\ngot:\n%s", gotBak)
	}
	gotCfg, err := os.ReadFile(PathIn(dir))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCfg) != minimalValidYAML {
		t.Fatalf("config.yaml changed after SaveToDir failure:\ngot:\n%s", gotCfg)
	}
}

func TestVerifyDirIdentity(t *testing.T) {
	base := privateDir(t)
	dirA := filepath.Join(base, "a")
	dirB := filepath.Join(base, "b")
	mkdirMode(t, dirA, 0o700)
	mkdirMode(t, dirB, 0o700)

	parent, err := safefsUnguarded(false).OpenDir(base)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()

	lstatA, err := parent.Lstat("a")
	if err != nil {
		t.Fatal(err)
	}
	openA, err := parent.OpenDir("a")
	if err != nil {
		t.Fatal(err)
	}
	defer openA.Close()
	statA, err := openA.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyDirIdentity(dirA, lstatA, statA); err != nil {
		t.Fatalf("verifyDirIdentity(same dir) = %v, want nil", err)
	}

	openB, err := parent.OpenDir("b")
	if err != nil {
		t.Fatal(err)
	}
	defer openB.Close()
	statB, err := openB.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyDirIdentity(dirA, lstatA, statB); !errors.Is(err, safefs.ErrChanged) {
		t.Fatalf("verifyDirIdentity(different dir) = %v, want safefs.ErrChanged", err)
	}
	if err := verifyDirIdentity(dirA, lstatA, nil); !errors.Is(err, safefs.ErrChanged) {
		t.Fatalf("verifyDirIdentity(nil) = %v, want safefs.ErrChanged", err)
	}
}

func TestSaveWithBackupRefusesSwappedDirBetweenLstatAndOpen(t *testing.T) {
	skipOnWindows(t)
	base := privateDir(t)
	dir := filepath.Join(base, DirName)
	decoy := filepath.Join(base, "decoy")
	moved := filepath.Join(base, "moved")
	mkdirMode(t, dir, 0o755)
	mkdirMode(t, decoy, 0o755)
	writeMode(t, PathIn(dir), minimalValidYAML, 0o600)
	writeMode(t, PathIn(decoy), minimalValidYAML, 0o600)

	hash, err := FileHash(dir)
	if err != nil || hash == "" {
		t.Fatalf("FileHash() = (%q, %v), want non-empty hash", hash, err)
	}

	swapped := false
	origHook := beforeOpenDirHook
	beforeOpenDirHook = func(path string, leaf bool) {
		if !leaf || swapped {
			return
		}
		swapped = true
		if err := os.Rename(dir, moved); err != nil {
			t.Errorf("rename orig dir: %v", err)
			return
		}
		if err := os.Rename(decoy, dir); err != nil {
			t.Errorf("rename decoy dir: %v", err)
		}
	}
	t.Cleanup(func() { beforeOpenDirHook = origHook })

	next := validTestConfig(securitypolicy.ProfileExtraStrict)
	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	backupPath, _, err := SaveWithBackup(dir, next, hash, now)
	if !swapped {
		t.Fatal("beforeOpenDirHook did not fire")
	}
	if err == nil || !errors.Is(err, safefs.ErrChanged) || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("SaveWithBackup(swapped dir) = (%q, %v), want safefs.ErrChanged", backupPath, err)
	}
	if backupPath != "" {
		t.Fatalf("SaveWithBackup(swapped dir) backupPath = %q, want empty", backupPath)
	}
	if got := modeOf(t, dir).Perm(); got != 0o755 {
		t.Fatalf("swapped decoy dir mode changed to %04o, want 0755", got)
	}
	if got := modeOf(t, moved).Perm(); got != 0o755 {
		t.Fatalf("original dir mode changed to %04o, want 0755", got)
	}
	for _, checkDir := range []string{dir, moved} {
		backups, err := filepath.Glob(filepath.Join(checkDir, "config.yaml.bak-*"))
		if err != nil {
			t.Fatal(err)
		}
		if len(backups) != 0 {
			t.Fatalf("%s got unexpected backup files: %v", checkDir, backups)
		}
	}
}

func TestSaveWithBackupReturnsCommittedHash(t *testing.T) {
	dir := writeSecureConfig(t, minimalValidYAML)
	hash, err := FileHash(dir)
	if err != nil {
		t.Fatal(err)
	}
	next := validTestConfig(securitypolicy.ProfileExtraStrict)
	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	_, newHash, err := SaveWithBackup(dir, next, hash, now)
	if err != nil {
		t.Fatalf("SaveWithBackup() error = %v", err)
	}
	written, err := os.ReadFile(PathIn(dir))
	if err != nil {
		t.Fatal(err)
	}
	if newHash == "" || newHash != hashBytes(written) {
		t.Fatalf("SaveWithBackup() hash = %q, want the hash of the committed bytes %q", newHash, hashBytes(written))
	}
	writeMode(t, PathIn(dir), minimalValidYAML+"# edited elsewhere\n", 0o600)
	if _, _, err := SaveWithBackup(dir, next, newHash, now.Add(time.Second)); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("save after an external edit = %v, want ErrConfigChanged", err)
	}
}
