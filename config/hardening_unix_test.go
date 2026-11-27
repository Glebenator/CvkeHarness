//go:build unix

package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// I5: systemd LoadCredential= files (root-owned 0400/0440 in the verified
// $CREDENTIALS_DIRECTORY) are accepted; ordinary files keep the owner-only
// rule.
func TestSystemdCredentialsDirectory(t *testing.T) {
	skipOnWindows(t)
	const me = 1000
	for _, tc := range []struct {
		name    string
		uid     uint32
		perm    os.FileMode
		credDir bool
		ok      bool
	}{
		{"root 0400 in credentials dir", 0, 0o400, true, true},
		{"root 0440 in credentials dir", 0, 0o440, true, true},
		{"own 0440 in credentials dir", me, 0o440, true, true},
		{"root 0444 in credentials dir", 0, 0o444, true, false},
		{"root 0640 in credentials dir", 0, 0o640, true, false},
		{"other uid 0400 in credentials dir", 4242, 0o400, true, false},
		{"root 0400 elsewhere", 0, 0o400, false, false},
		{"own 0440 elsewhere", me, 0o440, false, false},
		{"own 0600 elsewhere", me, 0o600, false, true},
		{"own 0400 elsewhere", me, 0o400, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSecretOwnerMode("/x/key", tc.uid, tc.perm, me, tc.credDir)
			if (err == nil) != tc.ok {
				t.Fatalf("checkSecretOwnerMode = %v, want ok=%v", err, tc.ok)
			}
		})
	}

	base := privateDir(t)
	origRoot := credentialsRoot
	credentialsRoot = filepath.Join(base, "run", "credentials")
	t.Cleanup(func() { credentialsRoot = origRoot })
	credDir := filepath.Join(credentialsRoot, "cvkeharness.service")
	mkdirMode(t, credDir, 0o700)
	key := filepath.Join(credDir, "api_key")
	writeMode(t, key, "systemd-credential-value-12345", 0o440)
	ref, err := formatFileRef(key)
	if err != nil {
		t.Fatal(err)
	}
	resolverWith := func(credEnv string) *Resolver {
		r := (&Config{}).SecretResolver()
		r.lookupEnv = func(k string) (string, bool) {
			if k == "CREDENTIALS_DIRECTORY" && credEnv != "" {
				return credEnv, true
			}
			return "", false
		}
		return r
	}
	if got, err := resolverWith(credDir).Resolve(context.Background(), ref); err != nil || got != "systemd-credential-value-12345" {
		t.Fatalf("0440 credential in $CREDENTIALS_DIRECTORY = (%q, %v)", got, err)
	}
	if _, err := resolverWith("").Resolve(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "0440") {
		t.Fatalf("0440 file without $CREDENTIALS_DIRECTORY = %v, want mode refusal", err)
	}

	// $CREDENTIALS_DIRECTORY outside /run/credentials/ is not trusted.
	fake := filepath.Join(base, "fake-creds")
	mkdirMode(t, fake, 0o700)
	fakeKey := filepath.Join(fake, "api_key")
	writeMode(t, fakeKey, "systemd-credential-value-12345", 0o440)
	fakeRef, _ := formatFileRef(fakeKey)
	if _, err := resolverWith(fake).Resolve(context.Background(), fakeRef); err == nil {
		t.Fatal("accepted 0440 file in a $CREDENTIALS_DIRECTORY outside /run/credentials/")
	}

	// F2: a systemd user manager's credentials directory, directly under
	// /run/user/<euid>/credentials/ (injected here), gets the same checks.
	origUser := userCredentialsRoot
	userRoot := filepath.Join(base, "run", "user", "1000", "credentials")
	userCredentialsRoot = func() string { return userRoot }
	t.Cleanup(func() { userCredentialsRoot = origUser })
	userDir := filepath.Join(userRoot, "cvkeharness-scheduler.service")
	mkdirMode(t, userDir, 0o700)
	userKey := filepath.Join(userDir, "provider-key")
	writeMode(t, userKey, "systemd-user-credential-67890", 0o440)
	userRef, _ := formatFileRef(userKey)
	if got, err := resolverWith(userDir).Resolve(context.Background(), userRef); err != nil || got != "systemd-user-credential-67890" {
		t.Fatalf("0440 credential in a user unit's $CREDENTIALS_DIRECTORY = (%q, %v)", got, err)
	}
	if _, err := resolverWith("").Resolve(context.Background(), userRef); err == nil {
		t.Fatal("accepted a 0440 user credential without $CREDENTIALS_DIRECTORY")
	}
	if _, err := resolverWith(userDir).Resolve(context.Background(), ref); err == nil {
		t.Fatal("$CREDENTIALS_DIRECTORY of one unit vouched for another directory")
	}
	nested := filepath.Join(userDir, "nested")
	mkdirMode(t, nested, 0o700)
	nestedKey := filepath.Join(nested, "provider-key")
	writeMode(t, nestedKey, "systemd-user-credential-67890", 0o440)
	nestedRef, _ := formatFileRef(nestedKey)
	if _, err := resolverWith(nested).Resolve(context.Background(), nestedRef); err == nil {
		t.Fatal("accepted a $CREDENTIALS_DIRECTORY nested below a unit's directory")
	}
}
