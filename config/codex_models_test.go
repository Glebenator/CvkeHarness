// Tests the Codex CLI login states and the cached model list next to the login.

package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCodexLoginStates(t *testing.T) {
	skipOnWindows(t)
	now := time.Now()
	login := func(exp time.Time) string {
		return `{"auth_mode":"chatgpt","tokens":{"access_token":"` + codexFixtureToken(exp) + `"}}`
	}
	for _, tt := range []struct {
		name  string
		body  string
		mode  os.FileMode
		want  CodexLoginState
		helps bool
	}{
		{"signed in", login(now.Add(72 * time.Hour)), 0o600, CodexSignedIn, true},
		{"expired", login(now.Add(-time.Hour)), 0o600, CodexExpired, true},
		{"api key", `{"OPENAI_API_KEY":"sk-fixture-not-a-real-key-000000000000"}`, 0o600, CodexAPIKeyMode, true},
		{"no tokens", `{"auth_mode":"chatgpt"}`, 0o600, CodexNotSignedIn, true},
		{"not json", `{`, 0o600, CodexUnreadable, true},
		{"open to others", login(now.Add(72 * time.Hour)), 0o644, CodexUnreadable, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := codexLoginFixture(t, tt.body, tt.mode)
			st := CheckCodexLogin(envOf(map[string]string{"CODEX_HOME": filepath.Dir(path)}), "", now)
			if st.State != tt.want || st.SignInHelps != tt.helps || st.OK != (tt.want == CodexSignedIn) {
				t.Fatalf("status = %+v, want state %d, sign-in helps %v", st, tt.want, tt.helps)
			}
		})
	}
	missing := filepath.Join(privateDir(t), ".codex")
	if st := CheckCodexLogin(envOf(map[string]string{"CODEX_HOME": missing}), "", now); st.State != CodexNotSignedIn || !st.SignInHelps {
		t.Fatalf("missing: %+v", st)
	}
	if st := CheckCodexLogin(envOf(map[string]string{"CODEX_HOME": "relative"}), "", now); st.State != CodexUnreadable || st.SignInHelps {
		t.Fatalf("relative home: %+v", st)
	}
}

func TestCodexCachedModels(t *testing.T) {
	skipOnWindows(t)
	const good = `{"fetched_at":"2026-12-01T00:00:00Z","models":[
		{"slug":"zeta","display_name":"Zeta","visibility":"list","priority":3},
		{"slug":"internal","visibility":"hide"},
		{"slug":"alpha","visibility":"list","priority":1},
		{"slug":"none","visibility":"none"},
		{"slug":"unmarked"},
		{"slug":"zeta","visibility":"list"},
		{"slug":" ","visibility":"list"},
		{"slug":"bad\u001b[31m","visibility":"list"},
		{"slug":"sk-CVKE-CONFIG-FAKE-KEY-000100020003","visibility":"list"}]}`
	fixture := func(t *testing.T, body string, mode os.FileMode) string {
		auth := codexLoginFixture(t, "{}", 0o600)
		writeMode(t, filepath.Join(filepath.Dir(auth), "models_cache.json"), body, mode)
		return auth
	}
	for _, mode := range []os.FileMode{0o600, 0o644} {
		got, err := CodexCachedModels(fixture(t, good, mode))
		if err != nil || !slices.Equal(got, []string{"zeta", "alpha"}) {
			t.Fatalf("mode %o: models = %q, %v", mode, got, err)
		}
	}
	big := `{"models":[{"slug":"big","visibility":"list","base_instructions":"` + strings.Repeat("x", 512<<10) + `"}]}`
	if got, err := CodexCachedModels(fixture(t, big, 0o644)); err != nil || !slices.Equal(got, []string{"big"}) {
		t.Fatalf("large cache: %q, %v", got, err)
	}
	for name, auth := range map[string]string{
		"missing":            codexLoginFixture(t, "{}", 0o600),
		"writable by others": fixture(t, good, 0o666),
		"not json":           fixture(t, "[", 0o600),
		"too large":          fixture(t, strings.Repeat(" ", maxCodexModelsBytes+1), 0o600),
	} {
		if got, err := CodexCachedModels(auth); err == nil || len(got) != 0 {
			t.Errorf("%s: models = %q, %v; want an error", name, got, err)
		}
	}
	real := fixture(t, good, 0o600)
	auth := codexLoginFixture(t, "{}", 0o600)
	if err := os.Symlink(filepath.Join(filepath.Dir(real), "models_cache.json"), filepath.Join(filepath.Dir(auth), "models_cache.json")); err != nil {
		t.Fatal(err)
	}
	if got, err := CodexCachedModels(auth); err == nil || len(got) != 0 {
		t.Fatalf("symlink: models = %q, %v; want an error", got, err)
	}
}
