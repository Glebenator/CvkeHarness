// Tests private key storage, path safety, validation, and permission failure messages.

package connection

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/config"
)

func privateTempHome(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	if !chainIsPrivate(base) {
		userHome, err := os.UserHomeDir()
		if err != nil {
			t.Skipf("no private temp home: %v", err)
		}
		base, err = os.MkdirTemp(userHome, ".cvkeharness-conntest-")
		if err != nil {
			t.Skipf("no private temp home: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(base) })
		if !chainIsPrivate(base) {
			t.Skipf("neither temp nor home has a private ancestor chain")
		}
	}
	return base
}

func TestStoreKeyWritesPrivateFile(t *testing.T) {
	home := privateTempHome(t)
	secret := "sk-live-abcdef123456"

	ref, err := StoreKey(home, "openai", "  "+secret+"\n")
	if err != nil {
		t.Fatalf("StoreKey() error = %v", err)
	}
	if !strings.HasPrefix(string(ref), "file://") {
		t.Fatalf("ref = %q, want file:// prefix", ref)
	}

	gotPath := KeyPath(home, "openai")
	wantPath := filepath.Join(home, config.DirName, "keys", "openai")
	if gotPath != wantPath {
		t.Fatalf("KeyPath() = %q, want %q", gotPath, wantPath)
	}

	if runtime.GOOS != "windows" {
		for _, check := range []struct {
			path string
			want os.FileMode
		}{
			{filepath.Join(home, config.DirName), 0o700},
			{filepath.Join(home, config.DirName, "keys"), 0o700},
			{gotPath, 0o600},
		} {
			fi, err := os.Stat(check.path)
			if err != nil {
				t.Fatalf("Stat(%q) error = %v", check.path, err)
			}
			if perm := fi.Mode().Perm(); perm != check.want {
				t.Fatalf("%q mode = %04o, want %04o", check.path, perm, check.want)
			}
		}
	}

	resolved, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), ref)
	if err != nil {
		t.Fatalf("Resolve(%q) error = %v", ref, err)
	}
	if resolved != secret {
		t.Fatalf("resolved secret = %q, want %q", resolved, secret)
	}
}

func TestStoreKeyRejectsShortOrSpaced(t *testing.T) {
	home := privateTempHome(t)
	cases := []string{
		"",
		"     ",
		"12345",
		"  abc  ",
		"sk-has space",
		"sk-has\ttab",
		"sk-has\nnewline",
		"sk-has\rcarriage",
		"sk-has\x00nul",
		"sk-has\x1besc",
	}

	for _, input := range cases {
		ref, err := StoreKey(home, "openai", input)
		if err == nil {
			t.Errorf("StoreKey(%q) succeeded with ref %q, want error", input, ref)
			continue
		}
		if err.Error() != "That doesn't look like an API key" {
			t.Errorf("StoreKey(%q) error = %q, want %q", input, err.Error(), "That doesn't look like an API key")
		}
		trimmed := strings.TrimSpace(input)
		if trimmed != "" && strings.Contains(err.Error(), trimmed) {
			t.Errorf("StoreKey(%q) error leaked input: %q", input, err.Error())
		}
	}
}

func TestStoreKeyRefusesLooseKeysDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	home := privateTempHome(t)
	cfgDir := filepath.Join(home, config.DirName)
	keysDir := filepath.Join(cfgDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keysDir, 0o755); err != nil {
		t.Fatal(err)
	}

	secret := "sk-super-secret-do-not-leak-987654"
	_, err := StoreKey(home, "openai", secret)
	if err == nil {
		t.Fatal("StoreKey() succeeded with a 0755 keys directory, want error")
	}
	msg := err.Error()
	if strings.Contains(msg, secret) {
		t.Fatalf("StoreKey() error leaked the key: %q", msg)
	}
	if !strings.Contains(msg, "chmod 700") {
		t.Fatalf("StoreKey() error = %q, want chmod 700 fix", msg)
	}
	wantDir := shortenHome(keysDir)
	if !strings.Contains(msg, wantDir) {
		t.Fatalf("StoreKey() error = %q, want directory %q", msg, wantDir)
	}
	if strings.Contains(strings.ToLower(msg), "your") || strings.Contains(msg, "!") {
		t.Fatalf("StoreKey() error violates copy rules: %q", msg)
	}

	fi, err := os.Stat(keysDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o755 {
		t.Fatalf("StoreKey() silently changed keys dir mode to %04o, want 0755", perm)
	}

	t.Setenv("HOME", home)
	_, err = StoreKey(home, "openai", secret)
	if err == nil {
		t.Fatal("StoreKey() succeeded with a 0755 keys directory under HOME, want error")
	}
	wantExact := "Can't save the key: ~/.cvkeharness/keys is readable by other users. Run chmod 700 ~/.cvkeharness/keys and try again."
	if err.Error() != wantExact {
		t.Fatalf("StoreKey() error = %q, want %q", err.Error(), wantExact)
	}
}

func TestStoreKeyAndKeyPathRejectUnsafeConnID(t *testing.T) {
	home := privateTempHome(t)
	secret := "sk-another-secret-never-leak-456789"
	badIDs := []string{
		"",
		".",
		"..",
		"../evil",
		"..\\evil",
		"a/b",
		"a\\b",
		"/etc/passwd",
		"bad\x00id",
	}

	for _, id := range badIDs {
		if got := KeyPath(home, id); got != "" {
			t.Errorf("KeyPath(home, %q) = %q, want empty string", id, got)
		}
		_, err := StoreKey(home, id, secret)
		if err == nil {
			t.Errorf("StoreKey(home, %q, secret) succeeded, want error", id)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("StoreKey(home, %q, secret) error leaked key: %q", id, err.Error())
		}
	}

	if _, err := os.Lstat(filepath.Join(home, config.DirName, "evil")); err == nil {
		t.Fatal("unsafe connID wrote a file outside keys directory")
	}
}

func TestShortenUnderHome(t *testing.T) {
	home := filepath.FromSlash("/Users/op")
	sep := string(filepath.Separator)
	cases := []struct {
		path string
		want string
		ok   bool
	}{
		{home + sep + ".cvkeharness" + sep + "keys", "~" + sep + ".cvkeharness" + sep + "keys", true},
		{home, "~", true},
		{filepath.FromSlash("/Users/op.old/.cvkeharness/keys"), filepath.FromSlash("/Users/op.old/.cvkeharness/keys"), false},
		{filepath.FromSlash("/var/tmp/keys"), filepath.FromSlash("/var/tmp/keys"), false},
	}

	for _, tc := range cases {
		got, ok := shortenUnder(home, tc.path)
		if got != tc.want || ok != tc.ok {
			t.Errorf("shortenUnder(%q, %q) = (%q, %v), want (%q, %v)", home, tc.path, got, ok, tc.want, tc.ok)
		}
	}
}
