// Tests that the Connection page zeroes pasted keys and maps config field paths to row labels.

package tui

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/sandbox"
)

func loadedTestPage(t *testing.T) *ConnectionPage {
	t.Helper()
	th := NewTheme(true, nil)
	p := newConnectionPage(ConfigOptions{
		Theme:         th,
		ConfigDir:     t.TempDir(),
		HomeDir:       t.TempDir(),
		LookupEnv:     func(string) (string, bool) { return "", false },
		SandboxStatus: func() sandbox.Status { return sandbox.Status{} },
		Check: func(context.Context, connection.Provider, string, string) connection.CheckResult {
			return connection.CheckResult{State: connection.Unreachable, Detail: "localhost:1234 (connection refused)"}
		},
	}, th)
	p.Load()
	cfg := &config.Config{
		Version:     config.SchemaVersion,
		Connections: map[string]config.Connection{"anthropic": {Provider: "anthropic", APIKey: "env://ANTHROPIC_API_KEY"}},
		Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: "anthropic", Model: "claude-sonnet-4-20250514"}},
	}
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
		"widgets.frobnicate.level: out of range":                                                            "out of range",
	}
	for raw, want := range cases {
		got := problemText(raw)
		if !strings.Contains(got, want) {
			t.Errorf("problemText(%q) = %q, want it to contain %q", raw, got, want)
		}
		for _, bad := range []string{"connections.", "models.", "tools.", "target.", "widgets.", "api_key", "REDACTED"} {
			if strings.Contains(got, bad) {
				t.Errorf("problemText(%q) = %q shows %q", raw, got, bad)
			}
		}
	}
}

func TestKeyFileProblemExpandsHomeAndChecksMode(t *testing.T) {
	home := t.TempDir()
	write := func(name string, mode os.FileMode) {
		path := filepath.Join(home, name)
		if err := os.WriteFile(path, []byte("not read"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("key", 0o600)
	write("ro", 0o400)
	write("loose", 0o644)
	cases := []struct{ raw, goos, want string }{
		{"~/key", "linux", ""},
		{"file://~/ro", "darwin", ""},
		{filepath.Join(home, "key"), "linux", ""},
		{"key", "linux", "Use an absolute path"},
		{"~/missing", "linux", "No file at this path"},
		{"~", "linux", "This is a folder"},
		{"~/loose", "linux", "mode is 0644"},
		{"~/loose", "windows", ""},
	}
	for _, c := range cases {
		got := keyFileProblem(home, c.raw, c.goos)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("keyFileProblem(%q, %s) = %q, want %q", c.raw, c.goos, got, c.want)
		}
	}
}

func TestKeyFileReasonShownInline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not checked on Windows")
	}
	p := loadedTestPage(t)
	loose := filepath.Join(t.TempDir(), "loose")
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
	p, cmd = p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(loose), Paste: true})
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
	if cmd != nil || p.result.saved {
		t.Fatal("a stale save result was applied after a reload")
	}
}

func TestPastedKeyZeroedAfterStoring(t *testing.T) {
	p := loadedTestPage(t)
	buf := pasteInto(t, p)
	if cmd := p.save(); cmd == nil {
		t.Fatalf("save did not start (err %q)", p.errNote)
	}
	ref := config.SecretRef("file://" + filepath.Join(t.TempDir(), "anthropic"))
	p.Update(connSaveMsg{gen: p.saveGen, storedRef: ref, err: config.ErrConfigChanged})
	assertZeroed(t, p, buf)
	if p.draft.keyMode != keyFile || p.draft.filePath == "" {
		t.Fatalf("draft after storing: mode %v path %q", p.draft.keyMode, p.draft.filePath)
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
