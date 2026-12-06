// Tests that the Connection page zeroes pasted keys and maps config field paths to row labels.

package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"gopkg.in/yaml.v3"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/sandbox"
)

func loadedTestPage(t *testing.T) *ConnectionPage {
	t.Helper()
	return loadedTestPageWith(t, NewTheme(true, nil), &config.Config{
		Version:     config.SchemaVersion,
		Connections: map[string]config.Connection{"anthropic": {Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"}},
		Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "anthropic", Model: "claude-sonnet-4-20250514"}},
	})
}

func loadedTestPageWith(t *testing.T, th Theme, cfg *config.Config) *ConnectionPage {
	t.Helper()
	p := newConnectionPage(ConfigOptions{
		Theme:         th,
		ConfigDir:     t.TempDir(),
		HomeDir:       privateTempDir(t),
		LookupEnv:     func(string) (string, bool) { return "", false },
		SandboxStatus: func() sandbox.Status { return sandbox.Status{} },
		Check: func(context.Context, connection.Provider, string, string) connection.CheckResult {
			return connection.CheckResult{State: connection.Unreachable, Detail: "localhost:1234 (connection refused)"}
		},
	}, th)
	p.Load()
	p, _ = p.Update(connectionLoadedMsg{gen: p.loadGen, cfg: cfg})
	if p.mode != modeEdit {
		t.Fatalf("mode = %v, want edit", p.mode)
	}
	return p
}

func pasteInto(t *testing.T, p *ConnectionPage) []byte {
	t.Helper()
	p.mode, p.focus = modeEdit, rowKey
	p, _ = p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if p.mode != modeKey {
		t.Fatalf("mode = %v, want key", p.mode)
	}
	p, _ = p.Update(tea.KeyMsg{Type: tea.KeyUp})
	p, _ = p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("sk-ant-secret123")})
	if string(p.draft.pasted) != "sk-ant-secret123" {
		t.Fatalf("pasted = %d bytes", len(p.draft.pasted))
	}
	return p.draft.pasted[:len(p.draft.pasted)]
}

func assertZeroed(t *testing.T, p *ConnectionPage, buf []byte) {
	t.Helper()
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte %d of the pasted key was not zeroed", i)
		}
	}
	if len(p.draft.pasted) != 0 {
		t.Fatalf("draft still holds %d pasted bytes", len(p.draft.pasted))
	}
}

func TestPastedKeyZeroedOnDiscardCloseAndModeChange(t *testing.T) {
	t.Run("key mode change", func(t *testing.T) {
		p := loadedTestPage(t)
		buf := pasteInto(t, p)
		p.Update(tea.KeyMsg{Type: tea.KeyDown})
		assertZeroed(t, p, buf)
	})
	t.Run("backspace and clear", func(t *testing.T) {
		p := loadedTestPage(t)
		buf := pasteInto(t, p)
		p.Update(tea.KeyMsg{Type: tea.KeyBackspace})
		if buf[len(buf)-1] != 0 {
			t.Fatal("backspace left the removed byte in memory")
		}
		p.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
		assertZeroed(t, p, buf)
	})
	t.Run("discard", func(t *testing.T) {
		p := loadedTestPage(t)
		buf := pasteInto(t, p)
		p.Update(tea.KeyMsg{Type: tea.KeyEsc})
		p.Update(tea.KeyMsg{Type: tea.KeyEsc})
		if p.mode != modeEdit || p.focus != rowDiscard {
			t.Fatalf("Esc on a dirty page: mode %v focus %v", p.mode, p.focus)
		}
		p.Update(tea.KeyMsg{Type: tea.KeyEnter})
		assertZeroed(t, p, buf)
	})
	t.Run("provider change", func(t *testing.T) {
		p := loadedTestPage(t)
		buf := pasteInto(t, p)
		p.Update(tea.KeyMsg{Type: tea.KeyEsc})
		p.focus = rowProvider
		p.Update(tea.KeyMsg{Type: tea.KeyEnter})
		if p.mode != modeProviders {
			t.Fatalf("mode = %v, want providers", p.mode)
		}
		p.provSel = 0
		p.Update(tea.KeyMsg{Type: tea.KeyEnter})
		if p.draft.providerID != "openai" {
			t.Fatalf("provider = %q", p.draft.providerID)
		}
		assertZeroed(t, p, buf)
	})
	t.Run("close page", func(t *testing.T) {
		p := loadedTestPage(t)
		buf := pasteInto(t, p)
		v := NewConfigView(p.opts)
		v.conn = p
		v.closeConnection()
		if v.conn != nil {
			t.Fatal("page still open")
		}
		assertZeroed(t, p, buf)
	})
	t.Run("reload", func(t *testing.T) {
		p := loadedTestPage(t)
		buf := pasteInto(t, p)
		p.Load()
		p.Update(connectionLoadedMsg{gen: p.loadGen})
		assertZeroed(t, p, buf)
	})
}

func TestProblemTextNeverShowsFieldPaths(t *testing.T) {
	cases := map[string]string{
		"connections.anthropic.api_key: set a secret_ref for this connection":                               "API key: set a secret_ref for this connection",
		"connections.p.base_url: must be an http or https URL with a host and no embedded credentials":      "Base URL: must be an http or https URL",
		"connections.x.provider: unsupported provider \"foo\" (supported: openrouter, openai)":              "Provider: unsupported provider",
		"models.primary: must specify both connection and model":                                            "Primary model: must specify both connection and model",
		"set models.primary.connection and models.primary.model, then rerun cvkeharness doctor":             "Primary model: set Primary model, then rerun",
		"models.fast.connection: unknown connection \"lm\"; add it under connections: or choose another":    "Fast model: unknown connection",
		"sandbox: invalid value \"x\"; must be \"required\" or \"preferred\"":                               "Sandbox: invalid value",
		"tools.tavily_api_key is invalid: unsupported secret_ref scheme":                                    "is invalid: unsupported secret_ref scheme",
		"connections.\"bad id\": connection ID must be non-empty and contain no spaces, slashes, or colons": "connection ID must be non-empty",
		"target.id must be a non-secret identifier of up to 64 characters":                                  "must be a non-secret identifier",
		"widgets.frobnicate.level: out of range":                                                            "Config file: out of range",
		"connections.lab@home.api_key: set a secret_ref for this connection":                                "API key: set a secret_ref for this connection",
		"connections.a.b.base_url: must be an http or https URL with a host and no embedded credentials":    "Base URL: must be an http or https URL",
		"connections.lab@home.name: too long":                                                               "Connection: too long",
		"taint.untrusted_roots must contain absolute filesystem paths":                                      "Config file: must contain absolute filesystem paths",
		"security: security setting filesystem.delete: must be allow, ask, or deny":                         "Security profile: security setting Delete files: must be allow, ask, or deny",
		"security: security list services.allow: blank entry":                                               "Security profile: security list Allowed units: blank entry",
		"security: unknown security setting \"nope.unknown\"":                                               "Security profile: unknown security setting \"nope.unknown\"",
		"set widgets.frobnicate.level before saving":                                                        "Config file: set widgets.frobnicate.level before saving",
		"connections.lab\"home.api_key: set a secret_ref for this connection":                               "API key: set a secret_ref for this connection",
		"connections.lab\"home.base_url is invalid: must be an http or https URL":                           "Base URL is invalid: must be an http or https URL",
		"connections.a\"b\".provider: unsupported provider \"x\"":                                           "Provider: unsupported provider",
		"Fast model setting x.foo is unknown":                                                               "Config file: Fast model setting x.foo is unknown",
		"see e.g. the docs":                                                                                 "see e.g. the docs",
	}
	for raw, want := range cases {
		got := problemText(raw)
		if !strings.Contains(got, want) {
			t.Errorf("problemText(%q) = %q, want it to contain %q", raw, got, want)
		}
		for _, bad := range []string{"connections.", "models.", "tools.", "target.", "taint.", "filesystem.", "services.", "@home", "\"home", "api_key", "REDACTED"} {
			if strings.Contains(got, bad) {
				t.Errorf("problemText(%q) = %q shows %q", raw, got, bad)
			}
		}
	}
	if got := problemText("widgets.frobnicate.level: out of range"); strings.Contains(got, "widgets.") {
		t.Errorf("leading unknown path leaked: %q", got)
	}
}

func TestInlinePathMapperPreservesDottedValues(t *testing.T) {
	cfgPath := "/tmp/home/.cvkeharness/config.yaml"
	homes := []string{"/tmp/home"}
	p := loadedTestPage(t)
	cases := []struct {
		name       string
		raw        string
		wantConfig string
		wantBanner string
	}{
		{
			name:       "quoted unknown connection prod.west",
			raw:        `models.primary.connection: unknown connection "prod.west"`,
			wantConfig: `Primary model: unknown connection "prod.west"`,
			wantBanner: `Primary model: unknown connection "prod.west"`,
		},
		{
			name:       "single-quoted unknown connection prod.west",
			raw:        `models.primary.connection: unknown connection 'prod.west'`,
			wantConfig: `Primary model: unknown connection 'prod.west'`,
			wantBanner: `Primary model: unknown connection 'prod.west'`,
		},
		{
			name:       "quoted unsupported provider my.gateway",
			raw:        `connections.local.provider: unsupported provider "my.gateway"`,
			wantConfig: `Provider: unsupported provider "my.gateway"`,
			wantBanner: `Provider: unsupported provider "my.gateway"`,
		},
		{
			name:       "quoted model qwen.qwen3",
			raw:        `models.primary.model: unknown model "qwen.qwen3"`,
			wantConfig: `Primary model: unknown model "qwen.qwen3"`,
			wantBanner: `Primary model: unknown model "qwen.qwen3"`,
		},
		{
			name:       "unquoted host gateway.corp after leading field",
			raw:        `connections.local.base_url: dial tcp: lookup gateway.corp: no such host`,
			wantConfig: `Base URL: dial tcp: lookup gateway.corp: no such host`,
			wantBanner: `Base URL: dial tcp: lookup gateway.corp: no such host`,
		},
		{
			name:       "unquoted host gateway.corp mid-message",
			raw:        `dial tcp: lookup gateway.corp: no such host`,
			wantConfig: `dial tcp: lookup gateway.corp: no such host`,
			wantBanner: `Config file: dial tcp: lookup gateway.corp: no such host`,
		},
		{
			name:       "quoted sandbox strict.mode",
			raw:        `sandbox: invalid value "strict.mode"; must be "required" or "preferred"`,
			wantConfig: `Sandbox: invalid value "strict.mode"; must be "required" or "preferred"`,
			wantBanner: `Sandbox: invalid value "strict.mode"; must be "required" or "preferred"`,
		},
		{
			name:       "quoted security profile custom.v2",
			raw:        `security: unknown security profile "custom.v2"`,
			wantConfig: `Security profile: unknown security profile "custom.v2"`,
			wantBanner: `Security profile: unknown security profile "custom.v2"`,
		},
		{
			name:       "quoted webhook host web.corp",
			raw:        `notifications.webhook: host "web.corp" is not allowed`,
			wantConfig: `Notifications: host "web.corp" is not allowed`,
			wantBanner: `Notifications: host "web.corp" is not allowed`,
		},
		{
			name:       "quoted known root stays verbatim",
			raw:        `models.primary.connection: unknown connection "connections.anthropic.api_key"`,
			wantConfig: `Primary model: unknown connection "connections.anthropic.api_key"`,
			wantBanner: `Primary model: unknown connection "connections.anthropic.api_key"`,
		},
		{
			name:       "mid-message known connection path maps to API key",
			raw:        `missing secret for connections.anthropic.api_key`,
			wantConfig: `API key: missing secret for API key`,
			wantBanner: `API key: missing secret for API key`,
		},
		{
			name:       "mid-message known connection path after leading path maps to API key",
			raw:        `models.primary: can't resolve connections.anthropic.api_key; it isn't set`,
			wantConfig: `Primary model: can't resolve API key; it isn't set`,
			wantBanner: `Primary model: can't resolve API key; it isn't set`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := configErrorDisplay(cfgPath+": "+tc.raw, cfgPath, cfgPath, homes); got != tc.wantConfig {
				t.Errorf("configErrorDisplay = %q, want %q", got, tc.wantConfig)
			}
			if got := problemText(tc.raw); got != tc.wantBanner {
				t.Errorf("problemText = %q, want %q", got, tc.wantBanner)
			}
			if got := p.loadErrorText(errors.New(tc.raw), ""); got != tc.wantConfig {
				t.Errorf("loadErrorText = %q, want %q", got, tc.wantConfig)
			}
		})
	}
}

func TestKeyFileProblemExpandsHomeAndChecksMode(t *testing.T) {
	home := privateTempDir(t)
	write := func(name, content string, mode os.FileMode) {
		path := filepath.Join(home, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	const key = "sk-file-key-never-shown-0123456789"
	write("key", key, 0o600)
	cases := []struct{ raw, goos, want string }{
		{"~/key", runtime.GOOS, ""},
		{filepath.Join(home, "key"), runtime.GOOS, ""},
		{"key", "linux", "Path isn't absolute. Enter an absolute path, or start it with ~/."},
		{"~/missing", "linux", "No file at this path"},
		{"~", "linux", "This is a folder"},
		{"~/key", "windows", ""},
	}
	if runtime.GOOS != "windows" {
		write("ro", key, 0o400)
		write("loose", key, 0o644)
		write("exec", key, 0o700)
		write("empty", "", 0o600)
		write("short", "ab12", 0o600)
		shared := filepath.Join(home, "shared")
		if err := os.Mkdir(shared, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(shared, "key"), []byte(key), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(shared, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(home, "key"), filepath.Join(home, "link")); err != nil {
			t.Fatal(err)
		}
		cases = append(cases, []struct{ raw, goos, want string }{
			{"file://~/ro", runtime.GOOS, ""},
			{"~/loose", runtime.GOOS, "The file's mode is 0644, so other users can open it. Make it readable only by the owner (chmod 600), then try again."},
			{"~/exec", runtime.GOOS, "The file's mode is 0700, which isn't allowed for a key file. Make it readable only by the owner (chmod 600), then try again."},
			{"~/empty", runtime.GOOS, "The file is empty. Write the key to it, then try again."},
			{"~/short", runtime.GOOS, "The key in this file is too short to keep hidden. Use a key of at least 6 characters."},
			{"~/shared/key", runtime.GOOS, "A folder above this file can be changed by other users. Move the file to a private folder, then try again."},
			{"~/link", runtime.GOOS, "The path is a symlink. Enter the path of the real file."},
		}...)
	}
	for _, c := range cases {
		got := keyFileProblem(home, c.raw, c.goos)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("keyFileProblem(%q, %s) = %q, want %q", c.raw, c.goos, got, c.want)
		}
		if strings.Contains(got, "may read") || strings.Contains(got, key) || strings.Contains(got, home) {
			t.Errorf("keyFileProblem(%q) = %q leaks a path or the key, or says other users may read it", c.raw, got)
		}
	}
}

func TestKeyFileReasonShownInline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not checked on Windows")
	}
	p := loadedTestPage(t)
	loose := filepath.Join(p.opts.HomeDir, "loose")
	if err := os.WriteFile(loose, []byte("contents-never-shown"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	p.focus = rowKey
	p, _ = p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	p, cmd := p.Update(tea.KeyMsg{Type: tea.KeyDown})
	if p.draft.keyMode != keyFile {
		t.Fatalf("key mode = %v, want file", p.draft.keyMode)
	}
	p, cmd = p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("~/loose"), Paste: true})
	if cmd == nil {
		t.Fatal("no file check was scheduled")
	}
	p, _ = p.Update(cmd())
	frame := p.View(100, 30)
	for _, want := range []string{"Can't use this file", "chmod 600"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("key page lacks %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "contents-never-shown") {
		t.Fatalf("key page shows the file contents:\n%s", frame)
	}
}

func TestStaleModelResultsDropped(t *testing.T) {
	p := loadedTestPage(t)
	p.lookupEnv = func(string) (string, bool) { return "sk-env", true }
	p.focus = rowPrimary
	p, cmd := p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil || p.modelsSt != modelsLoading {
		t.Fatalf("no model fetch started (state %v)", p.modelsSt)
	}
	stale := connModelsMsg{gen: p.keyGen, res: connection.CheckResult{State: connection.KeyWorks, Models: []string{"stale-model"}}}
	p.Update(tea.KeyMsg{Type: tea.KeyEsc})
	p.focus = rowProvider
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	p.provSel = 3
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if p.draft.providerID != "lmstudio" {
		t.Fatalf("provider = %q", p.draft.providerID)
	}
	p.focus = rowPrimary
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if p.modelsSt != modelsLoading {
		t.Fatalf("second fetch not started (state %v)", p.modelsSt)
	}
	p.Update(stale)
	if len(p.models) != 0 || p.modelsSt == modelsReady {
		t.Fatalf("stale model list applied after a provider change: %v", p.models)
	}
	p.Update(lmStudioProbeMsg{gen: p.loadGen - 1, res: connection.CheckResult{State: connection.KeyWorks}})
	if p.lmProbe != nil && p.lmProbe.State == connection.KeyWorks {
		t.Fatal("stale LM Studio probe applied")
	}
}

func TestSaveWaitsWhileBusyAndKeepsDraft(t *testing.T) {
	p := loadedTestPage(t)
	buf := pasteInto(t, p)
	p.busy = func() string { return "a turn is running…" }
	if cmd := p.save(); cmd != nil || p.saving {
		t.Fatal("busy save started")
	}
	if !strings.Contains(p.note, "Waits until") || string(buf) != "sk-ant-secret123" || len(p.draft.pasted) == 0 {
		t.Fatalf("busy save note %q, draft kept %v", p.note, len(p.draft.pasted) > 0)
	}
}

func TestSecondSaveIgnoredAndStaleSaveDropped(t *testing.T) {
	p := loadedTestPage(t)
	p.draft.primary = "claude-opus-4-5"
	if cmd := p.save(); cmd == nil || !p.saving {
		t.Fatalf("save did not start (note %q, err %q)", p.note, p.errNote)
	}
	if p.save() != nil {
		t.Fatal("a second save while one is in flight was not ignored")
	}
	gen := p.saveGen
	saved := &config.Config{
		Version:     config.SchemaVersion,
		Connections: map[string]config.Connection{"anthropic": {Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"}},
		Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "anthropic", Model: "claude-opus-4-5"}},
	}
	p.Load()
	p, cmd := p.Update(connSaveMsg{gen: gen, cfg: saved, check: connection.CheckResult{State: connection.KeyWorks}})
	if p.result.saved {
		t.Fatal("a stale save result was applied after a reload")
	}
	if cmd == nil {
		t.Fatal("a dropped save result did not release the save hold")
	}
	if _, ok := cmd().(ConnectionSaveFinishedMsg); !ok {
		t.Fatal("a dropped save result did not emit ConnectionSaveFinishedMsg")
	}
}

func TestPastedKeyZeroedAfterStoring(t *testing.T) {
	p := loadedTestPage(t)
	buf := pasteInto(t, p)
	if cmd := p.save(); cmd == nil {
		t.Fatalf("save did not start (err %q)", p.errNote)
	}
	ref := config.SecretRef("file://" + filepath.Join(t.TempDir(), "anthropic-20261202-150405"))
	saved := savedTestConfig("claude-sonnet-4-20250514")
	saved.Connections["anthropic"] = config.Connection{Provider: "anthropic", APIKey: ref}
	p.Update(connSaveMsg{gen: p.saveGen, storedRef: ref, cfg: saved, check: connection.CheckResult{State: connection.KeyWorks}})
	assertZeroed(t, p, buf)
	if p.draft.keyMode != keyFile || p.draft.filePath == "" {
		t.Fatalf("draft after storing: mode %v path %q", p.draft.keyMode, p.draft.filePath)
	}

	failed := loadedTestPage(t)
	pasteInto(t, failed)
	failed.save()
	failed.Update(connSaveMsg{gen: failed.saveGen, err: config.ErrConfigChanged})
	if failed.draft.keyMode != keyPaste || string(failed.draft.pasted) != "sk-ant-secret123" {
		t.Fatalf("a failed save dropped the pasted draft (mode %v, %d bytes)", failed.draft.keyMode, len(failed.draft.pasted))
	}
}

func TestRejectedKeyKeptUntilPastedAgain(t *testing.T) {
	p := loadedTestPage(t)
	buf := pasteInto(t, p)
	p.save()
	p.Update(connSaveMsg{gen: p.saveGen, rejected: true, check: connection.CheckResult{State: connection.Rejected, Detail: "401 invalid x-api-key"}})
	if !strings.Contains(p.View(100, 30), "Anthropic API rejected the key (401 invalid x-api-key). Not saved.") {
		t.Fatalf("rejection not shown:\n%s", p.View(100, 30))
	}
	p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("sk-ant-fresh-key")})
	for i, b := range buf {
		if b != 0 && i >= len("sk-ant-fresh-key") {
			t.Fatalf("byte %d of the rejected key survived a new paste", i)
		}
	}
	if string(p.draft.pasted) != "sk-ant-fresh-key" {
		t.Fatalf("new paste appended to the rejected key (%d bytes)", len(p.draft.pasted))
	}
}

func TestChooseConnIDSuffixes(t *testing.T) {
	conns := map[string]config.Connection{"openai": {}, "openai-2": {}, "anthropic": {}}
	for want, id := range map[string]string{"openai-3": "openai", "lmstudio": "lmstudio"} {
		if got := chooseConnID(conns, id); got != want {
			t.Errorf("chooseConnID(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestFastListOffersEveryConfiguredConnection(t *testing.T) {
	p := loadedTestPageWith(t, NewTheme(true, nil), &config.Config{
		Version: config.SchemaVersion,
		Connections: map[string]config.Connection{
			"anthropic":  {Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"},
			"lmstudio":   {Provider: "lmstudio", BaseURL: "http://localhost:1234/v1"},
			"openrouter": {Provider: "openrouter", APIKey: "env://OPENROUTER_API_KEY"},
		},
		Models: config.ModelsConfig{
			Primary: config.ModelBinding{Connection: "anthropic", Model: "claude-sonnet-4-20250514"},
			Fast:    config.ModelBinding{Connection: "lmstudio", Model: "local-model"},
		},
	})
	labels := func() []string {
		var out []string
		for _, e := range p.filtered() {
			out = append(out, e.label)
		}
		return out
	}
	p.focus = rowFast
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !p.listOpen || p.listRow != rowFast {
		t.Fatal("Fast list did not open")
	}
	if got := strings.Join(labels(), "|"); !strings.Contains(got, "LM Studio · local-model") {
		t.Fatalf("Fast list = %q, want the LM Studio binding", got)
	}
	p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("qwen-coder")})
	got := strings.Join(labels(), "|")
	for _, want := range []string{"LM Studio · qwen-coder", "OpenRouter · qwen-coder"} {
		if !strings.Contains(got, want) {
			t.Fatalf("Fast list for a typed ID = %q, want %q", got, want)
		}
	}
	for range slices.IndexFunc(p.filtered(), func(e listEntry) bool { return e.label == "OpenRouter · qwen-coder" }) {
		p.Update(tea.KeyMsg{Type: tea.KeyDown})
	}
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if p.draft.fast != "qwen-coder" || p.draft.fastConn != "openrouter" {
		t.Fatalf("picked fast = %q on %q, want qwen-coder on openrouter", p.draft.fast, p.draft.fastConn)
	}
	p.focus = rowFast
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("gpt-typed")})
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if p.draft.fast != "gpt-typed" || p.draft.fastConn != "" {
		t.Fatalf("typed fast = %q on %q, want gpt-typed on the Primary connection", p.draft.fast, p.draft.fastConn)
	}
}

func TestKeyFileReadyOnlyAfterCurrentCheck(t *testing.T) {
	p := loadedTestPage(t)
	if err := os.WriteFile(filepath.Join(p.opts.HomeDir, "key"), []byte("sk-file-key-not-read-0123"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.focus = rowKey
	p, _ = p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	p, _ = p.Update(tea.KeyMsg{Type: tea.KeyDown})
	if p.draft.keyMode != keyFile {
		t.Fatalf("key mode = %v, want file", p.draft.keyMode)
	}
	p, first := p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("~/key"), Paste: true})
	if first == nil {
		t.Fatal("no file check was scheduled")
	}
	stale := first()
	p, _ = p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(" ")})
	p, second := p.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	if second == nil {
		t.Fatal("no file check was scheduled after the edit")
	}
	for _, pending := range []tea.Msg{nil, stale} {
		if pending != nil {
			p, _ = p.Update(pending)
		}
		if p.keyReady() {
			t.Fatal("file key counts as ready before its check finished")
		}
		if msg := p.draftProblem(); !strings.Contains(msg, "being checked") {
			t.Fatalf("draft problem while pending = %q", msg)
		}
		if frame := p.View(100, 30); !strings.Contains(frame, "Checking…") {
			t.Fatalf("key page shows no pending check:\n%s", frame)
		}
	}
	p, _ = p.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if frame := p.View(100, 30); p.mode != modeEdit || !strings.Contains(frame, "warning: Checking…") {
		t.Fatalf("API key row shows no pending check:\n%s", frame)
	}
	p, _ = p.Update(second())
	if !p.keyReady() || p.draftProblem() != "" {
		t.Fatalf("file key after its check: ready %v, problem %q", p.keyReady(), p.draftProblem())
	}
}

func lineWith(frame, substr string) string {
	for _, l := range strings.Split(frame, "\n") {
		if strings.Contains(l, substr) {
			return l
		}
	}
	return ""
}

func TestCodexProviderRowInert(t *testing.T) {
	p := loadedTestPageWith(t, NewTheme(true, nil), &config.Config{
		Version:     config.SchemaVersion,
		Connections: map[string]config.Connection{"codex": {Provider: config.ProviderCodex}},
		Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "codex", Model: "gpt-6.2-sol"}},
	})
	if slices.Contains(p.focusables(), rowProvider) {
		t.Fatal("the codex Provider row is focusable")
	}
	p.activate(rowProvider)
	if p.mode != modeEdit {
		t.Fatalf("activating the codex Provider row changed the mode to %v", p.mode)
	}
	for _, h := range p.Hints() {
		if h.Label == "Change provider" {
			t.Fatal("hints offer Change provider for codex")
		}
	}
}

func TestShellCloseZeroesPastedKey(t *testing.T) {
	p := loadedTestPage(t)
	buf := pasteInto(t, p)
	cv := NewConfigView(p.opts)
	cv.conn = p
	s := New(Options{Views: map[ViewID]View{ViewConfig: cv}, Theme: &p.theme})
	s.Close()
	if cv.conn != nil {
		t.Fatal("Shell.Close left the Connection page open")
	}
	assertZeroed(t, p, buf)
}

func TestModelFilterMasksDraftAndPendingKeys(t *testing.T) {
	const first, second = "mylab-gateway-key-77", "otherlab-gate-key-88"
	for name, th := range map[string]Theme{"color": NewTheme(false, nil), "plain": NewTheme(true, nil)} {
		t.Run(name, func(t *testing.T) {
			p := loadedTestPageWith(t, th, &config.Config{
				Version:     config.SchemaVersion,
				Connections: map[string]config.Connection{"openai": {Provider: "openai", APIKey: "env://OPENAI_API_KEY"}},
				Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "openai", Model: "gpt-4o"}},
			})
			typeKey := func(k string) {
				p.mode, p.focus = modeEdit, rowKey
				p.Update(tea.KeyMsg{Type: tea.KeyEnter})
				p.keySel = 0
				p.setKeyMode(keyPaste)
				p.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
				p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)})
				p.Update(tea.KeyMsg{Type: tea.KeyEsc})
			}
			filterFrame := func(text string) string {
				p.focus = rowPrimary
				p.Update(tea.KeyMsg{Type: tea.KeyEnter})
				p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text)})
				return ansi.Strip(p.View(100, 30))
			}
			typeKey(first)
			frame := filterFrame(first)
			if strings.Contains(frame, first) || !strings.Contains(lineWith(frame, "Primary model"), "••••") {
				t.Fatalf("filter shows the draft key:\n%s", frame)
			}
			p.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if p.modelsSt != modelsLoading {
				t.Fatalf("model fetch not pending (state %v)", p.modelsSt)
			}
			typeKey(second)
			frame = filterFrame(first)
			if strings.Contains(frame, first) || strings.Contains(frame, second) {
				t.Fatalf("filter shows a pending key:\n%s", frame)
			}
			p.Update(tea.KeyMsg{Type: tea.KeyEnter})
			if p.draft.primary == first {
				t.Fatal("a pending key was committed as the model ID")
			}
		})
	}
}

func TestPlainStatusLinesHavePrefixes(t *testing.T) {
	p := loadedTestPageWith(t, NewTheme(true, nil), &config.Config{
		Version:     config.SchemaVersion,
		Connections: map[string]config.Connection{"lmstudio": {Provider: "lmstudio"}},
		Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "lmstudio", Model: "local-model"}},
	})
	p.lmProbe = &connection.CheckResult{State: connection.Unreachable}
	if l := lineWith(p.View(100, 30), "Provider"); !strings.Contains(l, "warning: Not reachable at localhost:1234") {
		t.Fatalf("LM Studio row = %q", l)
	}
	pasted := loadedTestPage(t)
	pasteInto(t, pasted)
	pasted.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if l := lineWith(pasted.View(100, 30), "API key"); !strings.Contains(l, "warning: Checked when saved") {
		t.Fatalf("API key row = %q", l)
	}
	for tone, want := range map[connection.Tone]string{connection.ToneOK: "ok: ", connection.ToneWarn: "warning: ", connection.ToneDanger: "error: ", connection.ToneMuted: "warning: "} {
		if got := plainTonePrefix(tone); got != want {
			t.Errorf("plainTonePrefix(%v) = %q, want %q", tone, got, want)
		}
	}
}

func savedTestConfig(model string) *config.Config {
	return &config.Config{
		Version:     config.SchemaVersion,
		Connections: map[string]config.Connection{"anthropic": {Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"}},
		Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "anthropic", Model: model}},
	}
}

func TestOldRecheckDroppedAfterNewerSaveAndBackupNoteKept(t *testing.T) {
	p := loadedTestPage(t)
	p.draft.primary = "claude-opus-4-5"
	p.save()
	p.Update(connSaveMsg{gen: p.saveGen, cfg: savedTestConfig("claude-opus-4-5"), backup: filepath.Join(p.opts.HomeDir, "config.yaml.bak-1"), check: connection.CheckResult{State: connection.Unreachable, Detail: "api.anthropic.com (timed out after 10s)"}})
	if p.result.action != "Check again" || p.focus != rowAction {
		t.Fatalf("unreachable save result = %+v", p.result)
	}
	p, cmd := p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("Check again started no recheck")
	}
	if frame := p.View(100, 30); !strings.Contains(frame, "Checking the key…") || !strings.Contains(frame, "Backup: ~/config.yaml.bak-1") {
		t.Fatalf("checking state lost the backup note:\n%s", frame)
	}
	old := connRecheckMsg{gen: p.checkGen, res: connection.CheckResult{State: connection.Rejected, Detail: "401 invalid x-api-key"}}
	p.draft.primary = "claude-haiku-4-5"
	p.save()
	p.Update(connSaveMsg{gen: p.saveGen, cfg: savedTestConfig("claude-haiku-4-5"), check: connection.CheckResult{State: connection.KeyWorks}})
	if p.result.text != "Saved. Chat is ready." {
		t.Fatalf("newer save result = %+v", p.result)
	}
	if _, cmd := p.Update(old); cmd != nil || p.result.text != "Saved. Chat is ready." {
		t.Fatalf("an old recheck replaced a newer save: %+v", p.result)
	}

	p.Update(connSaveMsg{gen: p.saveGen})
	p.result = saveResult{saved: true, tone: connection.ToneWarn, text: "Saved, not checked.", action: "Check again", note: "Backup: ~/config.yaml.bak-2"}
	p.mode, p.focus = modeEdit, rowAction
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	stale := connRecheckMsg{gen: p.checkGen, res: connection.CheckResult{State: connection.Rejected}}
	p.Update(tea.KeyMsg{Type: tea.KeyEsc})
	p.focus = rowKey
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	p.Update(tea.KeyMsg{Type: tea.KeyUp})
	if _, cmd := p.Update(stale); cmd != nil {
		t.Fatal("a recheck for the old credential was applied after a key change")
	}
	p.Update(tea.KeyMsg{Type: tea.KeyEsc})
	p.result = saveResult{saved: true, tone: connection.ToneWarn, text: "Saved, not checked.", action: "Check again", note: "Backup: ~/config.yaml.bak-2"}
	p.mode, p.focus = modeEdit, rowAction
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	p.Update(connRecheckMsg{gen: p.checkGen, res: connection.CheckResult{State: connection.KeyWorks, Models: []string{"a", "b"}}})
	if p.result.text != "Key works · 2 models available" || p.result.note != "Backup: ~/config.yaml.bak-2" {
		t.Fatalf("recheck result = %+v", p.result)
	}
	p.result = saveResult{saved: true, tone: connection.ToneWarn, text: "Saved, not checked.", action: "Check again", note: "Backup: ~/config.yaml.bak-2"}
	p.mode, p.focus = modeEdit, rowAction
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	p.Update(connRecheckMsg{gen: p.checkGen, res: connection.CheckResult{State: connection.KeyWorks, Models: []string{"only-one"}}})
	if p.result.text != "Key works · 1 model available" || p.result.note != "Backup: ~/config.yaml.bak-2" {
		t.Fatalf("singular recheck result = %+v", p.result)
	}
}

func TestViewsResolvePathsOnlyWhileLoading(t *testing.T) {
	var calls atomic.Int32
	prev := evalSymlinks
	evalSymlinks = func(p string) (string, error) {
		calls.Add(1)
		return prev(p)
	}
	t.Cleanup(func() { evalSymlinks = prev })
	p := loadedTestPage(t)
	key := filepath.Join(p.opts.HomeDir, "key")
	p.draft.keyMode, p.draft.filePath = keyFile, key
	p.View(100, 30)
	p.focus = rowKey
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	p.View(100, 30)
	p.applyLoaded(connectionLoadedMsg{gen: p.loadGen, err: errors.New("config file " + config.PathIn(configDirOf(p.opts)) + ": line 2: invalid YAML syntax")})
	p.View(100, 30)
	p.Update(tea.KeyMsg{Type: tea.KeyRight})
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	cvOpts := p.opts
	cvOpts.RunDoctor = func(context.Context, bool) doctor.Report { return doctor.Report{} }
	cv := NewConfigView(cvOpts)
	cv.View(100, 30)
	if n := calls.Load(); n != 0 {
		t.Fatalf("rendering resolved symlinks %d times", n)
	}
	p.Load()()
	cv.RefreshCmd(false)()
	if calls.Load() == 0 {
		t.Fatal("loading never resolved the home path")
	}
}

func TestRefusedSaveStartZeroesPastedClone(t *testing.T) {
	p := loadedTestPage(t)
	pasteInto(t, p)
	cv := NewConfigView(p.opts)
	cv.conn = p
	s := New(Options{Views: map[ViewID]View{ViewConfig: cv}, Theme: &p.theme})
	s.running = true
	started, ok := p.save()().(ConnectionSaveStartedMsg)
	if !ok || started.input == nil || len(started.input.pasted) == 0 {
		t.Fatalf("save start message = %#v", started)
	}
	clone := started.input.pasted
	_, next := s.Update(started)
	for i, b := range clone {
		if b != 0 {
			t.Fatalf("byte %d of the undispatched key copy was not zeroed", i)
		}
	}
	if next == nil {
		t.Fatal("the refused start sent the page nothing")
	}
	s.Update(next())
	if p.saving || !strings.Contains(p.note, "Waits until the turn finishes. Changes are kept.") || string(p.draft.pasted) != "sk-ant-secret123" {
		t.Fatalf("after a refused start: saving %v, note %q, draft %d bytes", p.saving, p.note, len(p.draft.pasted))
	}
}

func TestProblemConnIDReadsOnlyTheLeadingFieldPath(t *testing.T) {
	for raw, want := range map[string]string{
		"connections.anthropic.provider: unsupported provider \"x\"":                                        "anthropic",
		"connections.lab@home.api_key: set a secret_ref for this connection":                                "lab@home",
		"connections.lab.home.base_url: must be an http or https URL with a host":                           "lab.home",
		"connections.x.api_key is invalid: unsupported secret_ref scheme":                                   "x",
		"connections.\"bad id\": connection ID must be non-empty and contain no spaces, slashes, or colons": "bad id",
		"models.fast.connection: unknown connection \"connections.anthropic.provider\"; add it":             "",
		"set models.primary.connection and connections.anthropic.api_key, then rerun":                       "",
		"security: setting connections.anthropic.provider: must be allow, ask, or deny":                     "",
	} {
		got, ok := problemConnID(raw)
		if got != want || ok != (want != "") {
			t.Errorf("problemConnID(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
}

func TestModelIDContainingKeyIsRefused(t *testing.T) {
	const key = "mylab-gateway-key-77"
	for name, th := range map[string]Theme{"color": NewTheme(false, nil), "plain": NewTheme(true, nil)} {
		for _, row := range []editRow{rowPrimary, rowFast} {
			t.Run(fmt.Sprintf("%s/%d", name, row), func(t *testing.T) {
				p := loadedTestPageWith(t, th, &config.Config{
					Version: config.SchemaVersion,
					Connections: map[string]config.Connection{
						"openai": {Provider: "openai", APIKey: "env://OPENAI_API_KEY"},
						"spare":  {Provider: "lmstudio"},
					},
					Models: config.ModelsConfig{Primary: config.ModelBinding{Connection: "openai", Model: "gpt-4o"}},
				})
				p.mode, p.focus = modeEdit, rowKey
				p.Update(tea.KeyMsg{Type: tea.KeyEnter})
				p.keySel = 0
				p.setKeyMode(keyPaste)
				p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)})
				p.Update(tea.KeyMsg{Type: tea.KeyEsc})
				before := p.draft
				p.focus = row
				p.Update(tea.KeyMsg{Type: tea.KeyEnter})
				p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("model-" + key)})
				for _, e := range p.filtered() {
					if e.conn != "" && strings.Contains(e.model, key) {
						t.Fatalf("the list offers a connection row holding the key: %q", e.label)
					}
				}
				for _, k := range []tea.KeyMsg{{Type: tea.KeyEnter}, {Type: tea.KeyRunes, Runes: []rune("model-" + key)}, {Type: tea.KeyDown}, {Type: tea.KeyEnter}} {
					p.Update(k)
					if frame := ansi.Strip(p.View(100, 30)); strings.Contains(frame, key) {
						t.Fatalf("the page shows the key:\n%s", frame)
					}
				}
				if p.draft.primary != before.primary || p.draft.fast != before.fast || p.draft.fastConn != before.fastConn {
					t.Fatalf("a model ID holding the key was committed: primary %q fast %q", p.draft.primary, p.draft.fast)
				}
				if p.errNote == "" {
					t.Fatal("no refusal was shown")
				}
				cfg, _ := p.buildConfig()
				raw, err := yaml.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), key) {
					t.Fatalf("buildConfig holds the key:\n%s", raw)
				}
			})
		}
	}
}

func TestFastReopenKeepsUnsavedBinding(t *testing.T) {
	p := loadedTestPageWith(t, NewTheme(true, nil), &config.Config{
		Version: config.SchemaVersion,
		Connections: map[string]config.Connection{
			"anthropic": {Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"},
			"spare":     {Provider: "lmstudio", BaseURL: "http://localhost:1234/v1"},
		},
		Models: config.ModelsConfig{Primary: config.ModelBinding{Connection: "anthropic", Model: "claude-sonnet-4-20250514"}},
	})
	reopen := func() {
		p.focus = rowFast
		p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	}
	reopen()
	p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("nova")})
	idx := slices.IndexFunc(p.filtered(), func(e listEntry) bool { return e.label == "LM Studio · nova" })
	switch {
	case idx < 0:
		t.Fatalf("Fast list lacks the spare connection entry: %v", p.filtered())
	case idx == 0:
		p.Update(tea.KeyMsg{Type: tea.KeyDown})
		p.Update(tea.KeyMsg{Type: tea.KeyUp})
	default:
		for range idx {
			p.Update(tea.KeyMsg{Type: tea.KeyDown})
		}
	}
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if p.draft.fast != "nova" || p.draft.fastConn != "spare" {
		t.Fatalf("picked fast = %q on %q, want nova on spare", p.draft.fast, p.draft.fastConn)
	}
	reopen()
	if entries := p.filtered(); entries[p.highlight(entries)].label != "LM Studio · nova" {
		t.Fatalf("reopened Fast list highlights row %d of %v, want the unsaved binding", p.highlight(entries), entries)
	}
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if p.draft.fast != "nova" || p.draft.fastConn != "spare" {
		t.Fatalf("reopen and Enter changed fast to %q on %q", p.draft.fast, p.draft.fastConn)
	}

	reopen()
	p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("gpt-typed")})
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if p.draft.fast != "gpt-typed" || p.draft.fastConn != "" {
		t.Fatalf("typed fast = %q on %q", p.draft.fast, p.draft.fastConn)
	}
	reopen()
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if p.draft.fast != "gpt-typed" || p.draft.fastConn != "" {
		t.Fatalf("reopen and Enter changed the typed fast model to %q on %q", p.draft.fast, p.draft.fastConn)
	}
}

func TestReopenedPrimaryMasksPastedKey(t *testing.T) {
	const key = "mylab-gateway-key-77"
	for name, th := range map[string]Theme{"color": NewTheme(false, nil), "plain": NewTheme(true, nil)} {
		t.Run(name, func(t *testing.T) {
			p := loadedTestPageWith(t, th, &config.Config{
				Version:     config.SchemaVersion,
				Connections: map[string]config.Connection{"openai": {Provider: "openai", APIKey: "env://OPENAI_API_KEY"}},
				Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "openai", Model: "gpt-4o"}},
			})
			p.focus = rowPrimary
			p.Update(tea.KeyMsg{Type: tea.KeyEnter})
			p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("model-" + key)})
			p.Update(tea.KeyMsg{Type: tea.KeyEnter})
			if p.draft.primary != "model-"+key {
				t.Fatalf("primary = %q", p.draft.primary)
			}
			p.mode, p.focus = modeEdit, rowKey
			p.Update(tea.KeyMsg{Type: tea.KeyEnter})
			p.keySel = 0
			p.setKeyMode(keyPaste)
			p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)})
			p.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if frame := ansi.Strip(p.View(80, 24)); strings.Contains(frame, key) {
				t.Fatalf("edit page shows the key:\n%s", frame)
			}
			p.focus = rowPrimary
			p.Update(tea.KeyMsg{Type: tea.KeyEnter})
			if frame := ansi.Strip(p.View(80, 24)); strings.Contains(frame, key) {
				t.Fatalf("reopened Primary list shows the key:\n%s", frame)
			}
			p.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if msg := p.draftProblem(); !strings.Contains(msg, "contains the API key") {
				t.Fatalf("saving a model ID that holds the key is not blocked: %q", msg)
			}
		})
	}
}

func TestModelListRenderIsLinear(t *testing.T) {
	p := loadedTestPage(t)
	p.focus = rowPrimary
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	models := make([]string, 20000)
	for i := range models {
		models[i] = fmt.Sprintf("model-%05d", i)
	}
	p.modelsSt = modelsLoading
	p.applyModels(connection.CheckResult{State: connection.KeyWorks, Models: models})
	for _, filter := range []string{"", "model-1"} {
		p.filter = filter
		best := time.Hour
		for range 5 {
			start := time.Now()
			p.View(100, 30)
			best = min(best, time.Since(start))
		}
		if best > 50*time.Millisecond {
			t.Fatalf("rendering 20k models with filter %q took %s", filter, best)
		}
	}
}

func BenchmarkModelListRender(b *testing.B) {
	th := NewTheme(true, nil)
	p := newConnectionPage(ConfigOptions{Theme: th, ConfigDir: b.TempDir(), HomeDir: b.TempDir(), LookupEnv: func(string) (string, bool) { return "", false }, SandboxStatus: func() sandbox.Status { return sandbox.Status{} }}, th)
	p.Load()
	p.Update(connectionLoadedMsg{gen: p.loadGen, cfg: savedTestConfig("model-00042")})
	p.focus = rowPrimary
	p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	models := make([]string, 20000)
	for i := range models {
		models[i] = fmt.Sprintf("model-%05d", i)
	}
	p.modelsSt = modelsLoading
	p.applyModels(connection.CheckResult{State: connection.KeyWorks, Models: models})
	for b.Loop() {
		p.View(100, 30)
	}
}

func TestConnectionCauseOffersInTUIRemedyForMissingEnvVar(t *testing.T) {
	const name = "CVKE_TEST_UNSET_KEY_9F3A"
	_, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), config.SecretRef("env://"+name))
	if err == nil {
		t.Skipf("%s is set in this environment", name)
	}
	cliText := err.Error()
	got := ConnectionCause(fmt.Errorf("build provider for connection %q: %w", "anthropic", fmt.Errorf("API key %w", err)))
	want := "Set " + name + " before starting the TUI, or paste the key in Config › Connection."
	if !strings.Contains(got, want) || strings.Contains(got, "export ") || strings.Contains(got, "secret_ref") {
		t.Fatalf("ConnectionCause = %q, want it to offer %q", got, want)
	}
	if !strings.Contains(cliText, "export "+name) {
		t.Fatalf("the CLI resolver text changed: %q", cliText)
	}
}

func TestConnectionCauseStripsConfigPathWithSpaces(t *testing.T) {
	for _, path := range []string{"/Users/Alex Smith/.cvkeharness/config.yaml", `C:\Users\Alex Smith\.cvkeharness\config.yaml`, "/home/alex/.cvkeharness/config.yaml"} {
		got := ConnectionCause(errors.New(path + ": models.primary.model is required"))
		if strings.Contains(got, "Alex") || strings.Contains(got, "config.yaml") || !strings.HasPrefix(got, "Primary model") {
			t.Errorf("ConnectionCause(%q) = %q, want the path stripped and the field labelled", path, got)
		}
	}
}

func TestKeyPageHintsDoNotPromiseCtrlV(t *testing.T) {
	p := loadedTestPage(t)
	p.focus = rowKey
	p, _ = p.Update(tea.KeyMsg{Type: tea.KeyEnter})
	p, _ = p.Update(tea.KeyMsg{Type: tea.KeyUp})
	if p.mode != modeKey || p.draft.keyMode != keyPaste {
		t.Fatalf("mode %v, key mode %v; want the Paste key option", p.mode, p.draft.keyMode)
	}
	for _, h := range p.Hints() {
		if strings.Contains(strings.ToLower(h.Key), "ctrl+v") {
			t.Fatalf("key page hints = %v, want no Ctrl+V hint", p.Hints())
		}
	}
}
