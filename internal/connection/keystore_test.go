// Tests private key storage, path safety, validation, and permission failure messages.

package connection

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
)

var testNow = time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)

const testStamp = "-20261202-150405"

func storeTestKey(home, connID, key string) (config.SecretRef, error) {
	ref, _, err := StoreNewKey(home, connID, "openai", key, testNow)
	return ref, err
}

func occupyAllKeyNames(t *testing.T, keysDir, connID string) {
	t.Helper()
	base := connID + testStamp
	for i := 0; i <= maxKeySuffix; i++ {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		if err := os.MkdirAll(filepath.Join(keysDir, name, "occupied"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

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

func TestStoreNewKeyWritesPrivateFile(t *testing.T) {
	home := privateTempHome(t)
	secret := "sk-live-abcdef123456"

	ref, err := storeTestKey(home, "openai", "  "+secret+"\n")
	if err != nil {
		t.Fatalf("StoreNewKey() error = %v", err)
	}
	if !strings.HasPrefix(string(ref), "file://") {
		t.Fatalf("ref = %q, want file:// prefix", ref)
	}

	if got, want := KeyPath(home, "openai"), filepath.Join(home, config.DirName, "keys", "openai"); got != want {
		t.Fatalf("KeyPath() = %q, want %q", got, want)
	}
	gotPath := KeyPath(home, "openai"+testStamp)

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

	raw, err := os.ReadFile(gotPath)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", gotPath, err)
	}
	if !bytes.Equal(raw, []byte(secret)) {
		t.Fatal("stored key file bytes did not match expected key")
	}

	resolved, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), ref)
	if err != nil {
		t.Fatalf("Resolve(%q) error = %v", ref, err)
	}
	if resolved != secret {
		t.Fatal("resolved secret did not match expected key")
	}
}

func TestStoreNewKeyRejectsShortOrSpaced(t *testing.T) {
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
		ref, err := storeTestKey(home, "openai", input)
		if err == nil {
			t.Errorf("StoreNewKey(%q) succeeded with ref %q, want error", input, ref)
			continue
		}
		const wantInvalid = "Can't save the key: it isn't a valid API key. Paste the key again without spaces or line breaks."
		if err.Error() != wantInvalid {
			t.Errorf("StoreNewKey(%q) error = %q, want %q", input, err.Error(), wantInvalid)
		}
		trimmed := strings.TrimSpace(input)
		if trimmed != "" && strings.Contains(err.Error(), trimmed) {
			t.Errorf("StoreNewKey(%q) error leaked input: %q", input, err.Error())
		}
	}
}

func TestStoreNewKeyRefusesLooseKeysDir(t *testing.T) {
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
	_, err := storeTestKey(home, "openai", secret)
	if err == nil {
		t.Fatal("StoreNewKey() succeeded with a 0755 keys directory, want error")
	}
	msg := err.Error()
	if strings.Contains(msg, secret) {
		t.Fatalf("StoreNewKey() error leaked the key: %q", msg)
	}
	if !strings.Contains(msg, "chmod 700 ~/.cvkeharness/keys") {
		t.Fatalf("StoreNewKey() error = %q, want chmod 700 ~/.cvkeharness/keys fix", msg)
	}
	wantExact := "Can't save the key: ~/.cvkeharness/keys is readable by other users. Run chmod 700 ~/.cvkeharness/keys and try again."
	if msg != wantExact {
		t.Fatalf("StoreNewKey() error = %q, want %q", msg, wantExact)
	}
	if strings.Contains(msg, home) {
		t.Fatal("StoreNewKey() error included caller home path")
	}
	if strings.Contains(strings.ToLower(msg), "your") || strings.Contains(msg, "!") {
		t.Fatalf("StoreNewKey() error violates copy rules: %q", msg)
	}

	fi, err := os.Stat(keysDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o755 {
		t.Fatalf("StoreNewKey() silently changed keys dir mode to %04o, want 0755", perm)
	}
}

func TestStoreNewKeySanitizesConnIDAndKeyPathRejectsUnsafeNames(t *testing.T) {
	home := privateTempHome(t)
	secret := "sk-another-secret-never-leak-456789"
	unsafe := []string{
		"",
		"openai ",
		"Open AI",
		"../x",
		"a/b",
		".",
		"..",
		"../evil",
		"..\\evil",
		"a\\b",
		"/etc/passwd",
		"bad\x00id",
		"-leading-dash",
		"_leading_under",
		"UpperCase",
		strings.Repeat("a", 65),
	}
	for _, id := range unsafe {
		if got := KeyPath(home, id); got != "" {
			t.Errorf("KeyPath(home, %q) = %q, want empty string", id, got)
		}
	}

	stems := map[string]string{
		"":               "openai",
		"openai ":        "openai",
		"Open AI":        "open-ai",
		"../x":           "x",
		"a/b":            "a-b",
		".":              "openai",
		"..":             "openai",
		"../evil":        "evil",
		"..\\evil":       "evil",
		"a\\b":           "a-b",
		"/etc/passwd":    "etc-passwd",
		"bad\x00id":      "bad-id",
		"-leading-dash":  "leading-dash",
		"_leading_under": "leading_under",
		"UpperCase":      "uppercase",
		"Anthropic":      "anthropic",
		"lab@home":       "lab-home",
		"my-gateway_2":   "my-gateway_2",
	}
	keysDir := filepath.Join(home, config.DirName, "keys")
	for id, stem := range stems {
		if got := KeyFileBase(id, "openai"); got != stem {
			t.Errorf("KeyFileBase(%q, openai) = %q, want %q", id, got, stem)
		}
		ref, name, err := StoreNewKey(home, id, "openai", secret, testNow)
		if err != nil {
			t.Errorf("StoreNewKey(home, %q, ...) error = %v", id, err)
			continue
		}
		if !strings.HasPrefix(name, stem+testStamp) || !validKeyName(name) || KeyPath(home, name) != filepath.Join(keysDir, name) {
			t.Errorf("StoreNewKey(home, %q, ...) name = %q, want %s%s[-n]", id, name, stem, testStamp)
		}
		if resolved, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), ref); err != nil || resolved != secret {
			t.Errorf("Resolve(%q) = %v, want the stored key", ref, err)
		}
	}
	if got := KeyFileBase(strings.Repeat("A", 80), "openai"); len(got) > keyStampLimit || got != strings.Repeat("a", keyStampLimit) {
		t.Errorf("KeyFileBase(80 x A) = %q, want %d lowercase characters", got, keyStampLimit)
	}
	if got := KeyFileBase("@@@", "@@@"); got != "" {
		t.Errorf("KeyFileBase(@@@, @@@) = %q, want empty", got)
	}
	if _, _, err := StoreNewKey(home, "@@@", "@@@", secret, testNow); err == nil || strings.Contains(err.Error(), secret) || !strings.HasPrefix(err.Error(), "Can't save the key: ") {
		t.Errorf("StoreNewKey(@@@, @@@) error = %v, want a fixed key-name error", err)
	}
	for _, p := range []string{filepath.Join(home, config.DirName, "evil"), filepath.Join(home, "etc"), filepath.Join(home, config.DirName, "x")} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("an unsafe connection ID wrote outside the keys directory: %s", p)
		}
	}
}

func TestStoreNewKeyRefusesGroupWritableConfigDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	home := privateTempHome(t)
	cfgDir := filepath.Join(home, config.DirName)
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgDir, 0o770); err != nil {
		t.Fatal(err)
	}

	secret := "sk-group-writable-secret-123456"
	_, err := storeTestKey(home, "openai", secret)
	if err == nil {
		t.Fatal("StoreNewKey() succeeded with a group-writable .cvkeharness directory, want error")
	}
	msg := err.Error()
	if strings.Contains(msg, secret) {
		t.Fatal("StoreNewKey() error leaked secret")
	}
	if strings.Contains(strings.ToLower(msg), "your") || strings.Contains(msg, "!") {
		t.Fatalf("StoreNewKey() error violates copy rules: %q", msg)
	}
	if _, statErr := os.Lstat(filepath.Join(cfgDir, "keys")); !os.IsNotExist(statErr) {
		t.Fatalf("StoreNewKey() created keys directory under group-writable .cvkeharness: %v", statErr)
	}
}

func TestStoreNewKeyRefusesSymlinkedConfigAndKeysDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on Windows")
	}
	secret := "sk-symlink-refuse-secret-123456"

	t.Run("symlinked config dir", func(t *testing.T) {
		home := privateTempHome(t)
		target := filepath.Join(privateTempHome(t), "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(home, config.DirName)); err != nil {
			t.Fatal(err)
		}
		_, err := storeTestKey(home, "openai", secret)
		if err == nil {
			t.Fatal("StoreNewKey() succeeded with a symlinked .cvkeharness directory, want error")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatal("StoreNewKey() error leaked secret")
		}
		entries, err := os.ReadDir(target)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("symlink target was modified: %d entries", len(entries))
		}
	})

	t.Run("symlinked keys dir", func(t *testing.T) {
		home := privateTempHome(t)
		cfgDir := filepath.Join(home, config.DirName)
		if err := os.Mkdir(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(privateTempHome(t), "target-keys")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(cfgDir, "keys")); err != nil {
			t.Fatal(err)
		}
		_, err := storeTestKey(home, "openai", secret)
		if err == nil {
			t.Fatal("StoreNewKey() succeeded with a symlinked keys directory, want error")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatal("StoreNewKey() error leaked secret")
		}
		entries, err := os.ReadDir(target)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("symlink target was modified: %d entries", len(entries))
		}
	})
}

func TestStoreNewKeyPublishFailureDoesNotDiscloseConnIDOrKey(t *testing.T) {
	home := privateTempHome(t)
	connID := "overlap-conn-12345"
	secret := "sk-overlap-conn-12345-secret"

	cfgDir := filepath.Join(home, config.DirName)
	keysDir := filepath.Join(cfgDir, "keys")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	occupyAllKeyNames(t, keysDir, connID)

	t.Setenv("HOME", home)
	_, err := storeTestKey(home, connID, secret)
	if err == nil {
		t.Fatal("StoreNewKey() succeeded when every key name was taken, want error")
	}
	msg := err.Error()
	if strings.Contains(msg, connID) {
		t.Fatal("StoreNewKey() publish error disclosed connection ID")
	}
	if strings.Contains(msg, secret) {
		t.Fatal("StoreNewKey() publish error disclosed secret")
	}
	if !strings.Contains(msg, "~/.cvkeharness/keys") {
		t.Fatalf("StoreNewKey() publish error = %q, want fixed ~/.cvkeharness/keys label", msg)
	}
	if strings.Contains(msg, home) {
		t.Fatal("StoreNewKey() publish error disclosed caller home path")
	}
	if strings.Contains(strings.ToLower(msg), "your") || strings.Contains(msg, "!") {
		t.Fatalf("StoreNewKey() publish error violates copy rules: %q", msg)
	}

	entries, err := os.ReadDir(keysDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != maxKeySuffix+1 {
		t.Fatalf("keys directory left stray files after a failed store: %d entries", len(entries))
	}
}

func TestStoreNewKeyRejectsOversizedWithoutOverwritingExisting(t *testing.T) {
	home := privateTempHome(t)
	existing := "sk-existing-valid-key-123456"

	if _, err := storeTestKey(home, "openai", existing); err != nil {
		t.Fatalf("initial StoreNewKey() error = %v", err)
	}
	keyPath := KeyPath(home, "openai"+testStamp)
	before, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile(existing) error = %v", err)
	}

	oversized := strings.Repeat("k", config.MaxSecretFileBytes+1)
	_, err = storeTestKey(home, "openai", oversized)
	if err == nil {
		t.Fatal("StoreNewKey() accepted oversized key, want error")
	}
	const wantInvalid = "Can't save the key: it isn't a valid API key. Paste the key again without spaces or line breaks."
	if err.Error() != wantInvalid {
		t.Fatalf("StoreNewKey(oversized) error = %q, want %q", err.Error(), wantInvalid)
	}

	after, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile(after) error = %v", err)
	}
	if !bytes.Equal(after, before) {
		t.Fatal("oversized StoreNewKey() altered existing key file")
	}

	atLimit := strings.Repeat("m", config.MaxSecretFileBytes)
	ref, err := storeTestKey(home, "openai", atLimit)
	if err != nil {
		t.Fatalf("StoreNewKey(atLimit) error = %v", err)
	}
	resolved, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), ref)
	if err != nil {
		t.Fatalf("Resolve(atLimit) error = %v", err)
	}
	if resolved != atLimit {
		t.Fatal("resolved max-size secret did not match expected key")
	}
}

func TestStoreNewKeyRejectsReservedAndInvalidOverExisting(t *testing.T) {
	home := privateTempHome(t)
	existing := "sk-existing-valid-key-123456"

	ref, err := storeTestKey(home, "openai", existing)
	if err != nil {
		t.Fatalf("initial StoreNewKey() error = %v", err)
	}
	keyPath := KeyPath(home, "openai"+testStamp)
	before, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile(existing) error = %v", err)
	}

	rejected := []struct {
		name  string
		value string
	}{
		{"reserved REDACTED", "REDACTED"},
		{"padded REDACTED", "  REDACTED\n"},
		{"empty", ""},
		{"spaces", "     "},
		{"too short", "12345"},
		{"space inside", "sk-has space"},
		{"tab inside", "sk-has\ttab"},
		{"newline inside", "sk-has\nnewline"},
		{"carriage inside", "sk-has\rcarriage"},
		{"nul inside", "sk-has\x00nul"},
		{"escape inside", "sk-has\x1besc"},
		{"oversized", strings.Repeat("k", config.MaxSecretFileBytes+1)},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			const wantInvalid = "Can't save the key: it isn't a valid API key. Paste the key again without spaces or line breaks."
			if _, err := storeTestKey(home, "openai", tc.value); err == nil {
				t.Fatal("StoreNewKey() accepted rejected key, want error")
			} else if err.Error() != wantInvalid {
				t.Fatalf("StoreNewKey() error = %q, want %q", err.Error(), wantInvalid)
			}
			after, err := os.ReadFile(keyPath)
			if err != nil {
				t.Fatalf("ReadFile(after) error = %v", err)
			}
			if !bytes.Equal(after, before) {
				t.Fatal("rejected StoreNewKey() altered existing key file")
			}
		})
	}

	resolved, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), ref)
	if err != nil {
		t.Fatalf("Resolve(existing) error = %v", err)
	}
	if resolved != existing {
		t.Fatal("existing key no longer resolves after rejected saves")
	}
}

func TestStoreNewKeyNeverLeaksHomeBasenameAcrossStages(t *testing.T) {
	secret := "sk-home-basename-probe-987654"
	assertSafeError := func(t *testing.T, err error, home string) {
		t.Helper()
		if err == nil {
			t.Fatal("StoreNewKey() succeeded, want error")
		}
		msg := err.Error()
		if strings.Contains(msg, secret) {
			t.Fatal("StoreNewKey() error leaked key via home path")
		}
		if strings.Contains(msg, home) {
			t.Fatal("StoreNewKey() error leaked caller home path")
		}
		if strings.Contains(strings.ToLower(msg), "your") || strings.Contains(msg, "!") {
			t.Fatalf("StoreNewKey() error violates copy rules: %q", msg)
		}
	}

	makeHome := func(t *testing.T) string {
		t.Helper()
		parent := privateTempHome(t)
		return filepath.Join(parent, "home-"+secret)
	}

	t.Run("missing home", func(t *testing.T) {
		home := makeHome(t)
		_, err := storeTestKey(home, "openai", secret)
		assertSafeError(t, err, home)
	})

	t.Run("home is file", func(t *testing.T) {
		home := makeHome(t)
		if err := os.WriteFile(home, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := storeTestKey(home, "openai", secret)
		assertSafeError(t, err, home)
	})

	t.Run("config dir is file", func(t *testing.T) {
		home := makeHome(t)
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, config.DirName), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := storeTestKey(home, "openai", secret)
		assertSafeError(t, err, home)
	})

	t.Run("keys dir is file", func(t *testing.T) {
		home := makeHome(t)
		cfgDir := filepath.Join(home, config.DirName)
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "keys"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := storeTestKey(home, "openai", secret)
		assertSafeError(t, err, home)
	})

	t.Run("ref build error", func(t *testing.T) {
		parent := privateTempHome(t)
		home := filepath.Join(parent, "home#"+secret)
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := storeTestKey(home, "openai", secret)
		assertSafeError(t, err, home)
	})

	t.Run("publish failure", func(t *testing.T) {
		home := makeHome(t)
		occupyAllKeyNames(t, filepath.Join(home, config.DirName, "keys"), "openai")
		_, err := storeTestKey(home, "openai", secret)
		assertSafeError(t, err, home)
	})

	if runtime.GOOS != "windows" {
		t.Run("home is group writable", func(t *testing.T) {
			home := makeHome(t)
			if err := os.Mkdir(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(home, 0o770); err != nil {
				t.Fatal(err)
			}
			_, err := storeTestKey(home, "openai", secret)
			assertSafeError(t, err, home)
		})

		t.Run("config dir create fails", func(t *testing.T) {
			home := makeHome(t)
			if err := os.Mkdir(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(home, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(home, 0o700) })
			_, err := storeTestKey(home, "openai", secret)
			assertSafeError(t, err, home)
		})

		t.Run("config dir is group writable", func(t *testing.T) {
			home := makeHome(t)
			cfgDir := filepath.Join(home, config.DirName)
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(cfgDir, 0o770); err != nil {
				t.Fatal(err)
			}
			_, err := storeTestKey(home, "openai", secret)
			assertSafeError(t, err, home)
		})

		t.Run("keys dir create fails", func(t *testing.T) {
			home := makeHome(t)
			cfgDir := filepath.Join(home, config.DirName)
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(cfgDir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(cfgDir, 0o700) })
			_, err := storeTestKey(home, "openai", secret)
			assertSafeError(t, err, home)
		})

		t.Run("keys dir is 0311", func(t *testing.T) {
			home := makeHome(t)
			keysDir := filepath.Join(home, config.DirName, "keys")
			if err := os.MkdirAll(keysDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(keysDir, 0o311); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(keysDir, 0o700) })
			_, err := storeTestKey(home, "openai", secret)
			assertSafeError(t, err, home)
		})

		t.Run("keys dir is 0755", func(t *testing.T) {
			home := makeHome(t)
			keysDir := filepath.Join(home, config.DirName, "keys")
			if err := os.MkdirAll(keysDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(keysDir, 0o755); err != nil {
				t.Fatal(err)
			}
			_, err := storeTestKey(home, "openai", secret)
			assertSafeError(t, err, home)
		})
	}
}

func TestStoreNewKeyRefusesUnreadable0311KeysDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	home := privateTempHome(t)
	keysDir := filepath.Join(home, config.DirName, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keysDir, 0o311); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(keysDir, 0o700) })

	secret := "sk-0311-secret-do-not-leak-654321"
	_, err := storeTestKey(home, "openai", secret)
	if err == nil {
		t.Fatal("StoreNewKey() succeeded with a 0311 keys directory, want error")
	}
	msg := err.Error()
	if strings.Contains(msg, secret) {
		t.Fatal("StoreNewKey() error leaked secret")
	}
	if strings.Contains(msg, home) {
		t.Fatal("StoreNewKey() error leaked caller home path")
	}
	if !strings.Contains(msg, "chmod 700 ~/.cvkeharness/keys") {
		t.Fatalf("StoreNewKey() error = %q, want chmod 700 ~/.cvkeharness/keys remedy", msg)
	}
	if strings.Contains(strings.ToLower(msg), "your") || strings.Contains(msg, "!") {
		t.Fatalf("StoreNewKey() error violates copy rules: %q", msg)
	}
	fi, err := os.Stat(keysDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o311 {
		t.Fatalf("StoreNewKey() changed 0311 keys dir mode to %04o, want 0311", perm)
	}
}

func TestValidKeyNameRejectsWindowsReservedDeviceNames(t *testing.T) {
	reserved := []string{"nul", "con", "prn", "aux", "com1", "com9", "lpt1", "lpt9"}
	for _, id := range reserved {
		if validKeyNameForOS(id, "windows") {
			t.Errorf("validKeyNameForOS(%q, windows) = true, want false", id)
		}
	}
	allowed := []string{"openai", "com0", "com10", "lpt0", "lpt10", "console", "nullable"}
	for _, id := range allowed {
		if !validKeyNameForOS(id, "windows") {
			t.Errorf("validKeyNameForOS(%q, windows) = false, want true", id)
		}
	}
	if runtime.GOOS == "windows" {
		home := privateTempHome(t)
		for _, id := range reserved {
			if got := KeyPath(home, id); got != "" {
				t.Errorf("KeyPath(home, %q) = %q, want empty string", id, got)
			}
			if _, name, err := StoreNewKey(home, id, "openai", "sk-windows-reserved-123456", testNow); err != nil || name != id+testStamp {
				t.Errorf("StoreNewKey(home, %q, ...) = %q, %v; want %s", id, name, err, id+testStamp)
			}
		}
	}
}

func TestStoreNewKeyPicksFreshNamesAndNeverOverwrites(t *testing.T) {
	home := privateTempHome(t)
	now := time.Date(2026, 12, 2, 15, 4, 5, 0, time.FixedZone("EST", -5*3600))
	const taken = "anthropic-20261202-200405"
	keysDir := filepath.Join(home, config.DirName, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keysDir, taken), []byte("sk-ant-referenced-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	ref, name, err := StoreNewKey(home, "anthropic", "anthropic", "sk-ant-fresh-0123456789", now)
	if err != nil {
		t.Fatalf("StoreNewKey() error = %v", err)
	}
	if name != taken+"-1" || !strings.HasSuffix(string(ref), "/keys/"+name) {
		t.Fatalf("StoreNewKey() = %q, %q; want %s-1", ref, name, taken)
	}
	if got, _ := os.ReadFile(KeyPath(home, taken)); string(got) != "sk-ant-referenced-0123456789" {
		t.Fatal("StoreNewKey() overwrote an existing key file")
	}
	if got, _ := os.ReadFile(KeyPath(home, name)); string(got) != "sk-ant-fresh-0123456789" {
		t.Fatal("new key file does not hold the new key")
	}
	if _, second, err := StoreNewKey(home, "anthropic", "anthropic", "sk-ant-third-0123456789", now); err != nil || second != taken+"-2" {
		t.Fatalf("second StoreNewKey() = %q, %v; want %s-2", second, err, taken)
	}
	long := strings.Repeat("a", 64)
	if _, n, err := StoreNewKey(home, long, "anthropic", "sk-ant-long-0123456789", now); err != nil || !validKeyName(n) || len(n) > 64 || !strings.HasSuffix(n, "-20261202-200405") {
		t.Fatalf("StoreNewKey(long ID) = %q, %v", n, err)
	}
	if _, n, err := StoreNewKey(home, "Lab@Home", "anthropic", "sk-ant-lab-0123456789", now); err != nil || n != "lab-home-20261202-200405" {
		t.Fatalf("StoreNewKey(Lab@Home) = %q, %v; want lab-home-20261202-200405", n, err)
	}

	if err := RemoveKey(home, name); err != nil {
		t.Fatalf("RemoveKey() error = %v", err)
	}
	if _, err := os.Stat(KeyPath(home, name)); !os.IsNotExist(err) {
		t.Fatalf("RemoveKey() left the file (stat err %v)", err)
	}
	if err := RemoveKey(home, name); err != nil {
		t.Fatalf("RemoveKey() on a missing file = %v, want nil", err)
	}
	for _, bad := range []string{"../config.yaml", "", "Keys"} {
		err := RemoveKey(home, bad)
		if err == nil || !strings.HasPrefix(err.Error(), "Can't remove the key: ") || strings.Contains(err.Error(), home) {
			t.Fatalf("RemoveKey(%q) error = %v", bad, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, config.DirName)); err != nil {
		t.Fatal(err)
	}
}
