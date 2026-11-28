// Tests codex connection validation and the Codex CLI login lookup and file checks.

package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/provider"
)

const codexFixtureSig = "CVKE-CONFIG-FAKE-CODEX-SIG-p3Lm"

func codexFixtureToken(exp time.Time) string {
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	body, _ := json.Marshal(map[string]any{"exp": exp.Unix()})
	return head + "." + base64.RawURLEncoding.EncodeToString(body) + "." + codexFixtureSig
}

func codexLoginFixture(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(privateDir(t), ".codex")
	mkdirMode(t, dir, 0o700)
	path := filepath.Join(dir, "auth.json")
	writeMode(t, path, body, mode)
	return path
}

func envOf(kv map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := kv[k]
		return v, ok
	}
}

func TestCodexConnectionValidation(t *testing.T) {
	for _, tt := range []struct {
		name string
		conn Connection
		want string
	}{
		{"login only", Connection{Provider: "codex"}, ""},
		{"api key refused", Connection{Provider: "codex", APIKey: "env://OPENAI_API_KEY"}, "connections.main.api_key: a codex connection signs in with the Codex CLI login"},
		{"base url refused", Connection{Provider: "codex", BaseURL: "https://example.test/v1"}, "connections.main.base_url: a codex connection always uses the ChatGPT Codex backend"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := DefaultConfig()
			c.Connections = map[string]Connection{"main": tt.conn}
			c.Models.Primary = ModelBinding{Connection: "main", Model: "gpt-fixture"}
			err := c.Validate()
			if err == nil {
				err = c.CheckReady()
			}
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
	if KeylessProvider("codex") {
		t.Fatal("codex needs a login; it must not count as a keyless provider")
	}
	if _, err := DecodeStrict([]byte("version: 2\nconnections:\n  c:\n    provider: codex\n    auth_file: /tmp/x\n"), "config.yaml"); err == nil {
		t.Fatal("auth_file is not a supported field")
	}
}

func TestCodexAuthPath(t *testing.T) {
	home := privateDir(t)
	for _, tt := range []struct {
		name string
		env  map[string]string
		home string
		want string
		err  string
	}{
		{"default", nil, home, filepath.Join(home, ".codex", "auth.json"), ""},
		{"codex home", map[string]string{"CODEX_HOME": filepath.Join(home, "alt", ".codex")}, home, filepath.Join(home, "alt", ".codex", "auth.json"), ""},
		{"blank codex home", map[string]string{"CODEX_HOME": "  "}, home, filepath.Join(home, ".codex", "auth.json"), ""},
		{"relative codex home", map[string]string{"CODEX_HOME": "codex"}, home, "", "relative path"},
		{"unprotected codex home", map[string]string{"CODEX_HOME": filepath.Join(home, "codex-data")}, home, "", "not a directory CvkeHarness keeps away from tools"},
		{"no home", nil, "", "", "cannot find your home directory"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CodexAuthPath(envOf(tt.env), tt.home)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
			if !secrets.IsCredentialTarget(got) {
				t.Fatalf("%s is readable by tools", got)
			}
		})
	}
}

func TestLoadCodexLogin(t *testing.T) {
	skipOnWindows(t)
	token := codexFixtureToken(time.Now().Add(time.Hour))
	good := `{"auth_mode":"chatgpt","tokens":{"access_token":"` + token + `","account_id":"acct-fixture"}}`

	t.Run("valid", func(t *testing.T) {
		path := codexLoginFixture(t, good, 0o600)
		auth, err := LoadCodexLogin(path)
		if err != nil {
			t.Fatal(err)
		}
		if auth.AccessToken != token || auth.AccountID != "acct-fixture" || auth.Path != path || auth.Expires.IsZero() {
			t.Fatalf("auth = %+v", auth)
		}
		if strings.Contains(secrets.Mask("Bearer "+token), codexFixtureSig) {
			t.Fatal("the access token is not registered with the masker")
		}
	})
	t.Run("read only", func(t *testing.T) {
		if _, err := LoadCodexLogin(codexLoginFixture(t, good, 0o400)); err != nil {
			t.Fatal(err)
		}
	})

	cases := []struct {
		name  string
		setup func(t *testing.T) string
		want  string
	}{
		{"missing", func(t *testing.T) string {
			dir := filepath.Join(privateDir(t), ".codex")
			mkdirMode(t, dir, 0o700)
			return filepath.Join(dir, "auth.json")
		}, "No Codex CLI login found at"},
		{"api key mode", func(t *testing.T) string {
			return codexLoginFixture(t, `{"auth_mode":"apikey","OPENAI_API_KEY":"sk-CVKE-CONFIG-FAKE-KEY-0001"}`, 0o600)
		}, "is API-key mode; run `codex logout` then `codex login`"},
		{"no access token", func(t *testing.T) string {
			return codexLoginFixture(t, `{"auth_mode":"chatgpt","tokens":{}}`, 0o600)
		}, "does not contain a ChatGPT access token"},
		{"group readable", func(t *testing.T) string { return codexLoginFixture(t, good, 0o640) }, "expected 0600 or 0400"},
		{"world readable", func(t *testing.T) string { return codexLoginFixture(t, good, 0o644) }, "chmod 600"},
		{"symlink", func(t *testing.T) string {
			real := codexLoginFixture(t, good, 0o600)
			dir := filepath.Join(privateDir(t), ".codex")
			mkdirMode(t, dir, 0o700)
			link := filepath.Join(dir, "auth.json")
			if err := os.Symlink(real, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, "symlink"},
		{"symlinked directory", func(t *testing.T) string {
			real := codexLoginFixture(t, good, 0o600)
			base := privateDir(t)
			if err := os.Symlink(filepath.Dir(real), filepath.Join(base, ".codex")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(base, ".codex", "auth.json")
		}, "symlink"},
		{"not a file", func(t *testing.T) string {
			dir := filepath.Join(privateDir(t), ".codex")
			mkdirMode(t, filepath.Join(dir, "auth.json"), 0o700)
			return filepath.Join(dir, "auth.json")
		}, "auth.json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadCodexLogin(tc.setup(t))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), codexFixtureSig) || strings.Contains(err.Error(), "CVKE-CONFIG-FAKE-KEY") {
				t.Fatalf("error leaks the credential: %v", err)
			}
		})
	}

	t.Run("expired", func(t *testing.T) {
		expired := codexFixtureToken(time.Now().Add(-time.Hour))
		auth, err := LoadCodexLogin(codexLoginFixture(t, `{"tokens":{"access_token":"`+expired+`"}}`, 0o600))
		if err != nil {
			t.Fatal(err)
		}
		if !auth.ExpiredAt(time.Now()) {
			t.Fatalf("expiry not detected: %+v", auth.Expires)
		}
		msg := provider.CodexExpiredError(auth.Path, auth.Expires).Error()
		if !errors.Is(provider.CodexExpiredError(auth.Path, auth.Expires), provider.ErrCodexLogin) || !strings.Contains(msg, "`codex` once") || strings.Contains(msg, codexFixtureSig) {
			t.Fatalf("expired message = %q", msg)
		}
	})
}

func TestCheckCodexLogin(t *testing.T) {
	skipOnWindows(t)
	now := time.Now()
	login := func(exp time.Time) string {
		return `{"auth_mode":"chatgpt","tokens":{"access_token":"` + codexFixtureToken(exp) + `","account_id":"acct-fixture"}}`
	}
	status := func(t *testing.T, body string) CodexLoginStatus {
		path := codexLoginFixture(t, body, 0o600)
		st := CheckCodexLogin(envOf(map[string]string{"CODEX_HOME": filepath.Dir(path)}), "", now)
		if strings.Contains(st.Message+st.NextStep, codexFixtureSig) {
			t.Fatalf("status leaks the token: %+v", st)
		}
		return st
	}
	if st := status(t, login(now.Add(72*time.Hour))); !st.OK || st.Soon || st.NextStep != "" || !strings.Contains(st.Message, "ChatGPT login found at") || !strings.Contains(st.Message, "expires") {
		t.Fatalf("valid: %+v", st)
	}
	if st := status(t, login(now.Add(2*time.Hour))); !st.OK || !st.Soon || !strings.Contains(st.NextStep, "`codex`") {
		t.Fatalf("expiring soon: %+v", st)
	}
	if st := status(t, login(now.Add(-time.Hour))); st.OK || !strings.Contains(st.Message, "expired") || !strings.Contains(st.NextStep, "`codex`") {
		t.Fatalf("expired: %+v", st)
	}
	if st := status(t, `{"OPENAI_API_KEY":"sk-fixture-not-a-real-key-000000000000"}`); st.OK || !strings.Contains(st.Message, "API-key mode") {
		t.Fatalf("api key mode: %+v", st)
	}
	missing := filepath.Join(privateDir(t), ".codex")
	if st := CheckCodexLogin(envOf(map[string]string{"CODEX_HOME": missing}), "", now); st.OK || !strings.Contains(st.Message, "No Codex CLI login found") || !strings.Contains(st.NextStep, "`codex login`") {
		t.Fatalf("missing: %+v", st)
	}
	if st := CheckCodexLogin(envOf(map[string]string{"CODEX_HOME": "relative"}), "", now); st.OK || st.Path != "" || !strings.Contains(st.Message, "CODEX_HOME") {
		t.Fatalf("relative home: %+v", st)
	}
}
