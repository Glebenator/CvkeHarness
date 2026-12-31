// Tests the Config › Connection page: provider list, prefill, key modes, repair and goldens.

package tui_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/tui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

var anthropicModels = []string{
	"claude-3-5-haiku-latest", "claude-3-7-sonnet-latest", "claude-3-haiku-20240307",
	"claude-haiku-4-5", "claude-opus-4-1", "claude-opus-4-20250514", "claude-opus-4-5",
	"claude-sonnet-4-20250514", "claude-sonnet-4-5",
}

type checkFunc = func(context.Context, connection.Provider, string, string) connection.CheckResult

func stubCheck(lmUp bool, models []string) checkFunc {
	return func(_ context.Context, p connection.Provider, _, _ string) connection.CheckResult {
		if p.ID == "lmstudio" {
			if lmUp {
				return connection.CheckResult{State: connection.KeyWorks, Models: []string{"local-model"}}
			}
			return connection.CheckResult{State: connection.Unreachable, Detail: "localhost:1234 (connection refused)"}
		}
		return connection.CheckResult{State: connection.KeyWorks, Models: models}
	}
}

func lookupFrom(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

func runeKey(s string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)} }

var (
	keyUp    = tea.KeyMsg{Type: tea.KeyUp}
	keyDown  = tea.KeyMsg{Type: tea.KeyDown}
	keyEnter = tea.KeyMsg{Type: tea.KeyEnter}
	keyEsc   = tea.KeyMsg{Type: tea.KeyEsc}
	keyRight = tea.KeyMsg{Type: tea.KeyRight}
)

func openConnectionPage(t *testing.T, opts tui.ConfigOptions, th tui.Theme, w, h int) *tui.Shell {
	t.Helper()
	opts.Theme = th
	if opts.RunDoctor == nil {
		opts.RunDoctor = func(context.Context, bool) doctor.Report { return doctor.Report{} }
	}
	if opts.SandboxStatus == nil {
		opts.SandboxStatus = func() sandbox.Status { return sandbox.Status{Available: true, Mechanism: "seatbelt"} }
	}
	if opts.LookupEnv == nil {
		opts.LookupEnv = lookupFrom(nil)
	}
	if opts.Check == nil {
		opts.Check = stubCheck(false, anthropicModels)
	}
	cv := tui.NewConfigView(opts)
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewConfig: cv}, Theme: &th, Width: w, Height: h})
	sendKey(s, runeKey("4"))
	sendKey(s, runeKey("c"))
	return s
}

func writeConnConfig(t *testing.T, cfgDir string, conn config.Connection, primary, fast string) {
	t.Helper()
	cfg := &config.Config{
		Version:     config.SchemaVersion,
		Connections: map[string]config.Connection{conn.Provider: conn},
		Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: conn.Provider, Model: primary}},
		Security:    &sp.Selection{Version: sp.SchemaVersion, Profile: sp.ProfileReasonable},
		Sandbox:     config.SandboxPreferred,
	}
	if fast != "" {
		cfg.Models.Fast = config.ModelBinding{Connection: conn.Provider, Model: fast}
	}
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
}

func writeAnthropicConfig(t *testing.T, cfgDir string, key config.SecretRef, fast string) {
	t.Helper()
	writeConnConfig(t, cfgDir, config.Connection{Name: "Anthropic", Provider: "anthropic", APIKey: key}, "claude-sonnet-4-20250514", fast)
}

func focusTop(s *tui.Shell) {
	for range 8 {
		sendKey(s, keyUp)
	}
}

func frameOf(s *tui.Shell) string { return ansi.Strip(s.View()) }

func lineWith(frame, substr string) string {
	for _, l := range strings.Split(frame, "\n") {
		if strings.Contains(l, substr) {
			return l
		}
	}
	return ""
}

func TestConnectionPageProvidersFromEmpty(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	env := map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value-not-shown"}
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(env), Check: stubCheck(true, nil)}, colorTheme(true), 100, 30)
	frame := frameOf(s)
	for _, want := range []string{"Config › Connection", "Connect a model", "Continue", "Key found in environment", "Running on port 1234"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("provider list lacks %q:\n%s", want, frame)
		}
	}
	labels := []string{"OpenAI API", "Anthropic API", "OpenRouter", "LM Studio"}
	if runtime.GOOS != "windows" {
		labels = append(labels, "ChatGPT plan   ")
	}
	for _, label := range labels {
		if n := strings.Count(frame, label); n != 1 {
			t.Fatalf("%q appears %d times:\n%s", label, n, frame)
		}
	}
	if strings.Contains(frame, "soon") || strings.Contains(frame, "sk-ant-env") {
		t.Fatalf("provider list shows old copy or an env value:\n%s", frame)
	}
	if l := lineWith(frame, "Anthropic API"); !strings.Contains(l, "Key found in environment") {
		t.Fatalf("env note is not on the Anthropic row: %q", l)
	}

	down := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, Check: stubCheck(false, nil)}, colorTheme(true), 100, 30)
	if f := frameOf(down); !strings.Contains(f, "Not reachable at localhost:1234") {
		t.Fatalf("LM Studio down is not shown:\n%s", f)
	}
}

func TestConnectionPagePrefillsExisting(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "x"})}, colorTheme(true), 100, 30)
	frame := frameOf(s)
	if !strings.Contains(frame, "Anthropic API") || strings.Contains(frame, "Connect a model") {
		t.Fatalf("page did not open in edit mode:\n%s", frame)
	}
	if l := lineWith(frame, "Primary model"); !strings.Contains(l, "claude-sonnet-4-20250514") {
		t.Fatalf("Primary row = %q\n%s", l, frame)
	}
	for _, want := range []string{"Security profile", "Change in Config", "Sandbox", "Save changes", "Set in this process"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("edit page lacks %q:\n%s", want, frame)
		}
	}
}

func TestKeyRowEnvNotSet(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, colorTheme(true), 100, 30)
	if l := lineWith(frameOf(s), "API key"); !strings.Contains(l, "Not set in this process") {
		t.Fatalf("API key row = %q", l)
	}
	focusTop(s)
	sendKey(s, keyDown)
	sendKey(s, keyEnter)
	frame := frameOf(s)
	if strings.Contains(frame, "keys/anthropic") {
		t.Fatalf("key page names the key file:\n%s", frame)
	}
	for _, want := range []string{"Config › Connection › Anthropic API", "Paste key", "Environment variable", "Not set in this process", "Variables exported after the TUI started aren't visible to it.", "Absolute path, ~ allowed", "Must be readable only by the owner (chmod 600).", "Kept in " + filepath.FromSlash("~/.cvkeharness/keys") + ", never in config.yaml."} {
		if !strings.Contains(frame, want) {
			t.Fatalf("key page lacks %q:\n%s", want, frame)
		}
	}
}

func TestPastedKeyNeverRendered(t *testing.T) {
	const secret = "sk-ant-secret123"
	assertMasked := func(t *testing.T, stage, frame string) {
		t.Helper()
		for _, bad := range []string{"secret123", "123", "sk-ant", "XYZ789"} {
			if strings.Contains(frame, bad) {
				t.Fatalf("%s: frame shows %q:\n%s", stage, bad, frame)
			}
		}
	}
	for name, th := range map[string]tui.Theme{"color": colorTheme(true), "plain": plainTheme()} {
		t.Run(name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
			rejected := func(_ context.Context, p connection.Provider, _, _ string) connection.CheckResult {
				if p.ID == "lmstudio" {
					return connection.CheckResult{State: connection.Unreachable, Detail: "localhost:1234 (connection refused)"}
				}
				return connection.CheckResult{State: connection.Rejected, Detail: "401 invalid x-api-key"}
			}
			s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, Check: rejected}, th, 80, 24)
			focusTop(s)
			sendKey(s, keyDown)
			sendKey(s, keyEnter)
			sendKey(s, keyUp)
			sendKey(s, runeKey(secret))
			sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("XYZ789\n"), Paste: true})
			frame := frameOf(s)
			assertMasked(t, "paste field", frame)
			if !strings.Contains(frame, "••••") {
				t.Fatalf("paste field shows no mask:\n%s", frame)
			}
			sendKey(s, keyEnter)
			assertMasked(t, "after enter", frameOf(s))
			sendKey(s, keyEsc)
			frame = frameOf(s)
			assertMasked(t, "edit page", frame)
			if !strings.Contains(lineWith(frame, "API key"), "••••") {
				t.Fatalf("API key row shows no mask:\n%s", frame)
			}
			focusTop(s)
			sendKey(s, keyDown)
			sendKey(s, keyDown)
			_, cmd := s.Update(keyEnter)
			loading := frameOf(s)
			assertMasked(t, "loading models", loading)
			if !strings.Contains(loading, "Loading models…") {
				t.Fatalf("no loading line:\n%s", loading)
			}
			driveCmd(s, cmd)
			failed := frameOf(s)
			assertMasked(t, "model load failed", failed)
			if !strings.Contains(failed, "Couldn't load models (401 invalid x-api-key).") {
				t.Fatalf("no failure line:\n%s", failed)
			}
		})
	}
}

func TestRepairBannerMapsFieldLabels(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "", "")
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, colorTheme(true), 100, 30)
	frame := frameOf(s)
	if !strings.Contains(frame, "API key: set a secret_ref for this connection") {
		t.Fatalf("banner does not name the API key row:\n%s", frame)
	}
	for _, bad := range []string{"connections.", "api_key:", "REDACTED"} {
		if strings.Contains(frame, bad) {
			t.Fatalf("banner shows %q:\n%s", bad, frame)
		}
	}
}

func TestRepairModeOnParseError(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	if err := os.WriteFile(config.PathIn(cfgDir), []byte("version: 2\nconnections: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, colorTheme(true), 80, 24)
	frame := frameOf(s)
	for _, want := range []string{"Couldn't load config.yaml", "Edit config.yaml", "Start fresh", "line"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("repair page lacks %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, home) {
		t.Fatalf("repair page shows the full home path:\n%s", frame)
	}
	sendKey(s, keyRight)
	sendKey(s, keyEnter)
	if f := frameOf(s); !strings.Contains(f, "Edit "+filepath.FromSlash("~/.cvkeharness/config.yaml")+", then press r on the Config tab.") {
		t.Fatalf("edit note missing:\n%s", f)
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyLeft})
	sendKey(s, keyEnter)
	if f := frameOf(s); !strings.Contains(f, "Connect a model") || !strings.Contains(f, "OpenAI API") {
		t.Fatalf("start fresh did not open the provider list:\n%s", f)
	}
}

func TestCodexConnectionTypedModel(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeConnConfig(t, cfgDir, config.Connection{Provider: config.ProviderCodex}, "gpt-6.2-sol", "")
	calls := 0
	check := func(ctx context.Context, p connection.Provider, b, k string) connection.CheckResult {
		if p.ID != "lmstudio" {
			calls++
		}
		return stubCheck(false, nil)(ctx, p, b, k)
	}
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, Check: check}, colorTheme(true), 100, 30)
	frame := frameOf(s)
	if !strings.Contains(frame, "ChatGPT plan") || strings.Contains(frame, "soon") {
		t.Fatalf("codex provider row missing:\n%s", frame)
	}
	if strings.Contains(frame, "API key") || strings.Contains(frame, "Base URL") {
		t.Fatalf("codex connection shows a key or base URL row:\n%s", frame)
	}
	focusTop(s)
	frame = frameOf(s)
	if l := lineWith(frame, "Provider"); !strings.Contains(l, "▸") || !strings.Contains(flat(frame), "Change provider") {
		t.Fatalf("the Provider row cannot be changed: %q\n%s", l, frame)
	}
	sendKey(s, keyDown)
	sendKey(s, keyDown)
	sendKey(s, keyEnter)
	frame = frameOf(s)
	if calls != 0 || strings.Contains(frame, "Loading models") || strings.Contains(frame, "Connect a model") {
		t.Fatalf("codex model row fetched models or opened the provider list (calls=%d):\n%s", calls, frame)
	}
	if !strings.Contains(frame, "Type the full model ID and press Enter.") {
		t.Fatalf("codex model row is not type-only:\n%s", frame)
	}
	sendKey(s, runeKey("gpt-6.2-sol-typed"))
	sendKey(s, keyEnter)
	if l := lineWith(frameOf(s), "Primary model"); !strings.Contains(l, "gpt-6.2-sol-typed") {
		t.Fatalf("typed codex model not applied: %q", l)
	}
}

func TestEnterPicksHighlightedModel(t *testing.T) {
	const asTyped = `Use "demo" as typed`
	listed := []string{"demo-1-preview", "demo-2", "other-model"}
	for _, c := range []struct {
		name   string
		models []string
		keys   []tea.KeyMsg
		row    string
		want   string
	}{
		{"part of a listed ID", listed, []tea.KeyMsg{runeKey("demo")}, "demo-1-preview", "demo-1-preview"},
		{"other letter case", listed, []tea.KeyMsg{runeKey("DEMO-2")}, "demo-2", "demo-2"},
		{"up stays on the first match", listed, []tea.KeyMsg{runeKey("demo"), keyUp}, "demo-1-preview", "demo-1-preview"},
		{"second match", listed, []tea.KeyMsg{runeKey("demo"), keyDown}, "demo-2", "demo-2"},
		{"typed text is the last row", listed, []tea.KeyMsg{runeKey("demo"), keyDown, keyDown}, asTyped, "demo"},
		{"down stays on the last row", listed, []tea.KeyMsg{runeKey("demo"), keyDown, keyDown, keyDown}, asTyped, "demo"},
		{"typing again returns to the first match", listed, []tea.KeyMsg{runeKey("demo"), keyDown, keyDown, runeKey("-2")}, "demo-2", "demo-2"},
		{"exact ID", listed, []tea.KeyMsg{runeKey("demo-2")}, "demo-2", "demo-2"},
		{"exact ID behind another match", []string{"a-demo", "demo"}, []tea.KeyMsg{runeKey("demo")}, "demo", "demo"},
		{"no match", listed, []tea.KeyMsg{runeKey("luna")}, "luna", "luna"},
		{"no list", nil, []tea.KeyMsg{runeKey("sonnet")}, "sonnet", "sonnet"},
		{"moved with an empty filter", listed, []tea.KeyMsg{keyDown}, "demo-1-preview", "demo-1-preview"},
		{"no movement and no text", listed, nil, "claude-sonnet-4-20250514", "claude-sonnet-4-20250514"},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
			env := lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value-0123"})
			s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: env, Check: stubCheck(false, c.models)}, plainTheme(), 100, 30)
			focusTop(s)
			sendKey(s, keyDown)
			sendKey(s, keyDown)
			sendKey(s, keyEnter)
			for _, k := range c.keys {
				sendKey(s, k)
			}
			frame := frameOf(s)
			if got := highlightedListRow(frame); got != c.row {
				t.Fatalf("highlighted row = %q, want %q\n%s", got, c.row, frame)
			}
			sendKey(s, keyEnter)
			got := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lineWith(frameOf(s), "Primary model")), "> "))
			if want := "Primary model     " + c.want; got != want {
				t.Fatalf("Primary row = %q, want %q\n%s", got, want, frameOf(s))
			}
		})
	}
}

func TestTypedModelRowStaysVisible(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	env := lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value-0123"})
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: env}, plainTheme(), 80, 24)
	focusTop(s)
	sendKey(s, keyDown)
	sendKey(s, keyDown)
	sendKey(s, keyEnter)
	if f := frameOf(s); strings.Contains(f, "as typed") || !strings.Contains(f, "Type the full model ID and press Enter.") {
		t.Fatalf("an empty filter offers typed text:\n%s", f)
	}
	sendKey(s, runeKey("claude"))
	for i := range len(anthropicModels) + 1 {
		f := frameOf(s)
		if !strings.Contains(f, `Use "claude" as typed`) || !strings.Contains(f, "Not listed? Choose the last row.") || highlightedListRow(f) == "" {
			t.Fatalf("after %d moves the typed row or the highlight is missing:\n%s", i, f)
		}
		sendKey(s, keyDown)
	}
	if got := highlightedListRow(frameOf(s)); got != `Use "claude" as typed` {
		t.Fatalf("last row = %q", got)
	}
}

func writeRawConfig(t *testing.T, cfgDir, yaml string) {
	t.Helper()
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRepairBannerMapsRealValidatorMessages(t *testing.T) {
	const base = "version: 2\nconnections:\n  anthropic:\n    provider: anthropic\n    api_key: env://ANTHROPIC_API_KEY\nmodels:\n  primary:\n    connection: anthropic\n    model: claude-sonnet-4-5\n"
	for _, c := range []struct {
		name, yaml, want string
	}{
		{"lab@home without a key", "version: 2\nconnections:\n  lab@home:\n    provider: anthropic\nmodels:\n  primary:\n    connection: lab@home\n    model: claude-sonnet-4-5\n", "API key: set a secret_ref for this connection"},
		{"dotted ID with a bad base URL", "version: 2\nconnections:\n  lab.home:\n    provider: openai\n    base_url: ftp://x\n    api_key: env://OPENAI_API_KEY\nmodels:\n  primary:\n    connection: lab.home\n    model: gpt-4o\n", "Base URL: must be an http or https URL with a host and no embedded credentials"},
		{"unknown leading path", base + "taint:\n  untrusted_roots:\n    - relative/dir\n", "Config file: must contain absolute filesystem paths"},
		{"unknown embedded path", base + "security:\n  version: 2\n  profile: reasonable\n  overrides:\n    filesystem.delete: maybe\n", "Security profile: security setting Delete files: must be allow, ask, or deny"},
		{"quote inside the ID", "version: 2\nconnections:\n  'lab\"home':\n    provider: anthropic\nmodels:\n  primary:\n    connection: 'lab\"home'\n    model: claude-sonnet-4-5\n", "API key: set a secret_ref for this connection"},
	} {
		for name, th := range map[string]tui.Theme{"color": colorTheme(true), "plain": plainTheme()} {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				home, cfgDir := privateTempHome(t)
				writeRawConfig(t, cfgDir, c.yaml)
				if _, problems, err := config.LoadForRepair(cfgDir); err != nil || len(problems) == 0 {
					t.Fatalf("LoadForRepair() = %v, %v; want validator problems", problems, err)
				}
				frame := flat(frameOf(openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, th, 100, 30)))
				if !strings.Contains(frame, c.want) {
					t.Fatalf("banner lacks %q:\n%s", c.want, frame)
				}
				for _, bad := range []string{"connections.", "Connection@", "Connection\"", "@home", "\"home", "lab.home", "api_key", "base_url", "taint.", "filesystem.delete", "Config file: set", "REDACTED"} {
					if strings.Contains(frame, bad) {
						t.Fatalf("banner shows %q:\n%s", bad, frame)
					}
				}
			})
		}
	}
}

func TestEscOnDirtyPageKeepsDraft(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, colorTheme(true), 100, 30)
	focusTop(s)
	sendKey(s, keyDown)
	sendKey(s, keyDown)
	sendKey(s, keyEnter)
	sendKey(s, runeKey("my-custom-model"))
	sendKey(s, keyEnter)
	frame := frameOf(s)
	if !strings.Contains(lineWith(frame, "Primary model"), "my-custom-model") || !strings.Contains(frame, "Unsaved changes") {
		t.Fatalf("typed model not applied:\n%s", frame)
	}
	sendKey(s, keyEsc)
	frame = frameOf(s)
	if strings.Contains(frame, "Settings") || !strings.Contains(lineWith(frame, "Primary model"), "my-custom-model") {
		t.Fatalf("Esc on a dirty page closed it or lost the draft:\n%s", frame)
	}
	if l := lineWith(frame, "Discard changes"); !strings.Contains(l, "▸ Discard changes") {
		t.Fatalf("Discard changes is not focused: %q\n%s", l, frame)
	}
	sendKey(s, keyEnter)
	frame = frameOf(s)
	if !strings.Contains(lineWith(frame, "Primary model"), "claude-sonnet-4-20250514") || strings.Contains(frame, "Unsaved changes") {
		t.Fatalf("discard did not restore the draft:\n%s", frame)
	}
	sendKey(s, keyEsc)
	if f := frameOf(s); !strings.Contains(f, "Settings") {
		t.Fatalf("Esc on a clean page did not close it:\n%s", f)
	}
}

func TestConnectionPageGoldens(t *testing.T) {
	type scenario struct {
		name  string
		sizes [][2]int
		plain bool
		build func(t *testing.T, th tui.Theme, w, h int) *tui.Shell
	}
	both := [][2]int{{80, 24}, {100, 30}}
	scenarios := []scenario{
		{"connection_providers", both, false, func(t *testing.T, th tui.Theme, w, h int) *tui.Shell {
			home, cfgDir := privateTempHome(t)
			env := map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value"}
			return openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(env), Check: stubCheck(true, nil)}, th, w, h)
		}},
		{"connection_edit", both, false, func(t *testing.T, th tui.Theme, w, h int) *tui.Shell {
			home, cfgDir := privateTempHome(t)
			writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "claude-haiku-4-5")
			env := map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value"}
			s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(env), Check: stubCheck(false, anthropicModels)}, th, w, h)
			focusTop(s)
			sendKey(s, keyDown)
			sendKey(s, keyDown)
			sendKey(s, keyEnter)
			sendKey(s, runeKey("sonnet-4"))
			return s
		}},
		{"connection_key", both, false, func(t *testing.T, th tui.Theme, w, h int) *tui.Shell {
			home, cfgDir := privateTempHome(t)
			writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
			s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, th, w, h)
			focusTop(s)
			sendKey(s, keyDown)
			sendKey(s, keyEnter)
			sendKey(s, keyUp)
			sendKey(s, runeKey("sk-ant-api03-golden-secret-0123456789"))
			return s
		}},
		{"connection_repair", [][2]int{{80, 24}}, false, func(t *testing.T, th tui.Theme, w, h int) *tui.Shell {
			home, cfgDir := privateTempHome(t)
			writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
			if err := os.WriteFile(config.PathIn(cfgDir), []byte("version: 2\nconnections: [\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, th, w, h)
		}},
		{"connection_plain", [][2]int{{80, 24}}, true, func(t *testing.T, th tui.Theme, w, h int) *tui.Shell {
			home, cfgDir := privateTempHome(t)
			writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "claude-haiku-4-5")
			s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, th, w, h)
			focusTop(s)
			sendKey(s, keyDown)
			sendKey(s, keyEnter)
			sendKey(s, keyUp)
			sendKey(s, runeKey("sk-ant-api03-golden-secret-0123456789"))
			sendKey(s, keyEsc)
			return s
		}},
	}
	for _, sc := range scenarios {
		for _, sz := range sc.sizes {
			w, h := sz[0], sz[1]
			name := fmt.Sprintf("%s_%dx%d", sc.name, w, h)
			t.Run(name, func(t *testing.T) {
				th := colorTheme(true)
				if sc.plain {
					th = plainTheme()
				}
				if runtime.GOOS == "windows" && sc.name == "connection_providers" {
					t.Skip("ChatGPT plan is not offered on Windows")
				}
				raw := sc.build(t, th, w, h).View()
				assertFrameBounds(t, raw, w, h)
				if sc.plain && strings.Contains(raw, "\x1b") {
					t.Fatalf("plain theme emitted ANSI escapes:\n%q", raw)
				}
				frame := ansi.Strip(raw)
				for _, bad := range []string{"golden-secret", "0123456789", "sk-ant", "connections."} {
					if strings.Contains(frame, bad) {
						t.Fatalf("golden frame shows %q:\n%s", bad, frame)
					}
				}
				assertGolden(t, name, frame)
			})
		}
	}
}

func highlightedListRow(frame string) string {
	for _, l := range strings.Split(frame, "\n") {
		if strings.HasPrefix(l, strings.Repeat(" ", 22)+"> ") {
			return strings.TrimSpace(strings.TrimPrefix(l, strings.Repeat(" ", 22)+"> "))
		}
	}
	return ""
}

func TestFastKeepsBindingToMissingConnection(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeRawConfig(t, cfgDir, "version: 2\nconnections:\n  anthropic:\n    provider: anthropic\n    api_key: env://ANTHROPIC_API_KEY\nmodels:\n  primary:\n    connection: anthropic\n    model: claude-sonnet-4-5\n  fast:\n    connection: spare\n    model: nova\n")
	if _, problems, err := config.LoadForRepair(cfgDir); err != nil || len(problems) == 0 {
		t.Fatalf("LoadForRepair() = %v, %v", problems, err)
	}
	before := readFile(t, config.PathIn(cfgDir))
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value-0123"}), Check: stubCheck(false, anthropicModels)}, plainTheme(), 100, 30)
	focusTop(s)
	for range 3 {
		sendKey(s, keyDown)
	}
	sendKey(s, keyEnter)
	frame := frameOf(s)
	if got := highlightedListRow(frame); !strings.HasPrefix(got, "spare · nova") || !strings.Contains(got, "not configured") {
		t.Fatalf("reopened Fast list highlights %q, want the spare binding marked not configured\n%s", got, frame)
	}
	sendKey(s, keyEnter)
	if l := lineWith(frameOf(s), "Fast model        "); !strings.Contains(l, "spare · nova") {
		t.Fatalf("Enter changed the Fast binding: %q", l)
	}
	sendKey(s, keyDown)
	sendKey(s, keyDown)
	sendKey(s, keyEnter)
	frame = frameOf(s)
	if !strings.Contains(flat(frame), "Fast model can't be saved: connection spare isn't configured. Choose another Fast model, then save.") {
		t.Fatalf("save was not blocked:\n%s", frame)
	}
	if readFile(t, config.PathIn(cfgDir)) != before {
		t.Fatal("a blocked save wrote config.yaml")
	}
}

func TestLongFastRowKeepsNotConfiguredStatusAt80x24(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeRawConfig(t, cfgDir, "version: 2\nconnections:\n  anthropic:\n    provider: anthropic\n    api_key: env://ANTHROPIC_API_KEY\nmodels:\n  primary:\n    connection: anthropic\n    model: claude-sonnet-4-5\n  fast:\n    connection: spare\n    model: anthropic.claude-3-5-sonnet-20241022-v2.0\n")
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "placeholder-env-token"}), Check: stubCheck(false, anthropicModels)}, plainTheme(), 80, 24)
	defer s.Close()
	focusTop(s)
	for range 3 {
		sendKey(s, keyDown)
	}
	sendKey(s, keyEnter)
	raw := s.View()
	assertFrameBounds(t, raw, 80, 24)
	if strings.Contains(raw, "\x1b") {
		t.Fatalf("plain theme emitted ANSI escapes:\n%q", raw)
	}
	got := highlightedListRow(raw)
	if !strings.HasPrefix(got, "spare · ") || !strings.Contains(got, "not configured") {
		t.Fatalf("long Fast row clipped status at 80x24: %q\n%s", got, raw)
	}
}

func TestReopenedPrimaryHighlightsCurrentModel(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeConnConfig(t, cfgDir, config.Connection{Name: "Anthropic", Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"}, "claude-opus-4-5", "")
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value-0123"}), Check: stubCheck(false, anthropicModels)}, plainTheme(), 100, 30)
	if slices.Index(anthropicModels, "claude-opus-4-5") <= 0 {
		t.Fatal("the current model must be listed after the first row")
	}
	focusTop(s)
	sendKey(s, keyDown)
	sendKey(s, keyDown)
	sendKey(s, keyEnter)
	if got := highlightedListRow(frameOf(s)); got != "claude-opus-4-5" {
		t.Fatalf("reopened Primary list highlights %q, want the current model\n%s", got, frameOf(s))
	}
	sendKey(s, keyEnter)
	if l := lineWith(frameOf(s), "Primary model"); !strings.Contains(l, "claude-opus-4-5") {
		t.Fatalf("reopen and Enter changed the Primary model: %q", l)
	}
}

func TestUnconfiguredBindingIsNotTheFirstMatch(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	writeRawConfig(t, cfgDir, "version: 2\nconnections:\n  anthropic:\n    provider: anthropic\n    api_key: env://ANTHROPIC_API_KEY\nmodels:\n  primary:\n    connection: anthropic\n    model: claude-sonnet-4-5\n  fast:\n    connection: spare\n    model: nova\n")
	s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value-0123"}), Check: stubCheck(false, []string{"nova-lite", "other"})}, plainTheme(), 100, 30)
	focusTop(s)
	for range 3 {
		sendKey(s, keyDown)
	}
	sendKey(s, keyEnter)
	sendKey(s, runeKey("nova"))
	if got := highlightedListRow(frameOf(s)); got != "nova-lite" {
		t.Fatalf("highlighted row = %q, want the configured match", got)
	}
	sendKey(s, runeKey("-l"))
	if f := frameOf(s); strings.Contains(f, "not configured") {
		t.Fatalf("a binding that doesn't match is listed:\n%s", f)
	}
}

func TestHighlightedRowIsWhatEnterCommits(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	cfg := &config.Config{
		Version: config.SchemaVersion,
		Connections: map[string]config.Connection{
			"anthropic": {Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"},
			"spare":     {Provider: "lmstudio", BaseURL: "http://localhost:1234/v1"},
		},
		Models: config.ModelsConfig{
			Primary: config.ModelBinding{Connection: "anthropic", Model: "claude-sonnet-4-20250514"},
			Fast:    config.ModelBinding{Connection: "spare", Model: "nova"},
		},
		Security: &sp.Selection{Version: sp.SchemaVersion, Profile: sp.ProfileReasonable},
	}
	if err := cfg.SaveToDir(cfgDir); err != nil {
		t.Fatal(err)
	}
	for downs := range 4 {
		s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "sk-ant-env-value-0123"}), Check: stubCheck(false, []string{"nova-lite", "other"})}, plainTheme(), 100, 30)
		focusTop(s)
		for range 3 {
			sendKey(s, keyDown)
		}
		sendKey(s, keyEnter)
		sendKey(s, runeKey("nova"))
		for range downs {
			sendKey(s, keyDown)
		}
		highlighted := highlightedListRow(frameOf(s))
		sendKey(s, keyEnter)
		got := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lineWith(frameOf(s), "Fast model        ")), "> "))
		if highlighted == `Use "nova" as typed` {
			highlighted = "nova"
		}
		if want := "Fast model        " + highlighted; highlighted == "" || got != want {
			t.Fatalf("after %d downs the list highlighted %q but Enter committed %q", downs, highlighted, got)
		}
	}
}
