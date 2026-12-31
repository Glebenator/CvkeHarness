// Tests when doctor reports on the Codex CLI login and what it says.

package doctor

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
)

func TestCheckCodexLogin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Codex CLI login is unsupported on Windows")
	}
	home := t.TempDir()
	env := func(string) (string, bool) { return "", false }
	run := func(cfg *config.Config, noResolve bool) []Check {
		var got []Check
		checkCodexLogin(func(c Check) { got = append(got, c) }, cfg, env, home, time.Now(), noResolve)
		return got
	}
	with := func(kind string) *config.Config {
		return &config.Config{Connections: map[string]config.Connection{"main": {Provider: kind}}}
	}
	if got := run(nil, false); len(got) != 0 {
		t.Fatalf("no config: %+v", got)
	}
	if got := run(with("openai"), false); len(got) != 0 {
		t.Fatalf("no codex connection: %+v", got)
	}
	got := run(with(config.ProviderCodex), true)
	if len(got) != 1 || got[0].Status != StatusOK || got[0].Message != "not checked (--no-resolve)" {
		t.Fatalf("no-resolve: %+v", got)
	}
	got = run(with(config.ProviderCodex), false)
	if len(got) != 1 || got[0].ID != CodexLoginCheckID || got[0].Status != StatusProblem {
		t.Fatalf("missing login: %+v", got)
	}
	if !strings.Contains(got[0].Message, filepath.Join(home, ".codex", "auth.json")) || !strings.Contains(got[0].NextStep, "`codex login`") {
		t.Fatalf("missing login text: %+v", got[0])
	}
}
