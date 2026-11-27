package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/proc"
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
		{"missing version", strings.TrimPrefix(minimalValidYAML, "version: 2\n"), "unsupported config schema version 0"},
		{"old config version", strings.Replace(minimalValidYAML, "version: 2\nconnections", "version: 1\nconnections", 1), "unsupported config schema version 1"},
		{"old security version", strings.Replace(minimalValidYAML, "  version: 2", "  version: 1", 1), "unsupported security schema version 1"},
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

func TestUntrustedRootsConfig(t *testing.T) {
	root := filepath.Join(t.TempDir(), "third-party")
	base, err := DecodeStrict([]byte("version: 2\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	empty, err := DecodeStrict([]byte("version: 2\ntaint:\n  untrusted_roots: []\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DecodeStrict([]byte(fmt.Sprintf("version: 2\ntaint:\n  untrusted_roots: [%q]\n", root)), "")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := base.EffectiveSecurity()
	e, _ := empty.EffectiveSecurity()
	c, _ := cfg.EffectiveSecurity()
	if e.Hash != p.Hash || c.Hash == p.Hash {
		t.Fatal("policy hash did not distinguish the configured root")
	}
	for _, yaml := range []string{"untrusted_roots: [relative]", "unknown: []", "untrusted_roots: relative"} {
		if _, err := DecodeStrict([]byte("version: 2\ntaint:\n  "+yaml+"\n"), ""); err == nil {
			t.Errorf("accepted %q", yaml)
		}
	}
}
