// Tests golden UI snapshots, resize bounds, hostile-string sanitization, and plain-mode detection.

package tui_test

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/tui"
	"github.com/glebenator/cvkeharness/provider"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

var updateGolden = flag.Bool("update", false, "update golden snapshot files")

func plainTheme() tui.Theme {
	r := lipgloss.NewRenderer(io.Discard)
	r.SetColorProfile(termenv.Ascii)
	return tui.NewTheme(true, r)
}

func colorTheme(dark bool) tui.Theme {
	r := lipgloss.NewRenderer(io.Discard)
	r.SetColorProfile(termenv.ANSI256)
	r.SetHasDarkBackground(dark)
	return tui.NewTheme(false, r)
}

func defaultStatus() tui.StatusInfo {
	return tui.StatusInfo{
		Target:  approval.Target{Host: "web-01", Environment: "staging", Verified: true},
		Sandbox: sandbox.Status{Available: true, Mechanism: "seatbelt"},
		Profile: sp.ProfileReasonable,
		Model:   "claude-sonnet",
		Conn:    connection.Working,
	}
}

func assertGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	wantBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update to generate)", path, err)
	}
	want := string(wantBytes)
	if filepath.Separator == '\\' {
		got = strings.ReplaceAll(got, `\`, "/")
	}
	if got != want {
		t.Errorf("snapshot mismatch for %s\n--- WANT ---\n%s\n--- GOT ---\n%s", name, want, got)
	}
}

func assertFrameBounds(t *testing.T, frame string, width, height int) {
	t.Helper()
	lines := strings.Split(frame, "\n")
	if len(lines) > height {
		t.Errorf("frame height %d exceeds terminal height %d", len(lines), height)
	}
	for i, line := range lines {
		if w := ansi.StringWidth(line); w > width {
			t.Errorf("line %d width %d exceeds terminal width %d: %q", i+1, w, width, ansi.Strip(line))
		}
	}
}

func TestGoldenSnapshots(t *testing.T) {
	sizes := [][2]int{{100, 30}, {80, 24}, {60, 20}}

	scenarios := []struct {
		name  string
		build func(w, h int) *tui.Shell
	}{
		{
			name: "empty",
			build: func(w, h int) *tui.Shell {
				th := plainTheme()
				return tui.New(tui.Options{
					Status: tui.StatusInfo{
						Target:  approval.Target{Host: "localhost"},
						Sandbox: sandbox.Status{Available: true, Mechanism: "seatbelt"},
						Profile: sp.ProfileReasonable,
						Model:   "claude-sonnet",
					},
					Theme: &th, Width: w, Height: h,
				})
			},
		},
		{
			name: "streamed_answer",
			build: func(w, h int) *tui.Shell {
				th := plainTheme()
				s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: w, Height: h})
				s.Chat().AppendUser("Why is nginx using so much disk?")
				s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: "The access log under /var/log/nginx/access.log has grown to 4.2 GiB.\n"})
				s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: "Logrotate did not run because the daily timer is inactive."})
				s.Chat().ApplyEvent(agent.Event{Kind: agent.EventUsage, Usage: &provider.Usage{InputTokens: 1240, OutputTokens: 86}})
				s.Chat().ApplyEvent(agent.Event{Kind: agent.EventNotice, Text: "Context trimmed: 1 older message dropped."})
				return s
			},
		},
		{
			name: "tool_collapsed",
			build: func(w, h int) *tui.Shell {
				th := plainTheme()
				s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: w, Height: h})
				s.Chat().AppendUser("Check files in /etc/nginx")
				s.Chat().ApplyEvent(agent.Event{
					Kind: agent.EventToolStarted,
					Tool: &agent.ToolEvent{CallID: "c1", Name: "shell", Summary: "ls -la /etc/nginx", Confinement: "confined", Decision: "allow"},
				})
				s.Chat().ApplyEvent(agent.Event{
					Kind: agent.EventToolFinished,
					Tool: &agent.ToolEvent{CallID: "c1", Name: "shell", Summary: "ls -la /etc/nginx", Confinement: "confined", Decision: "allow", Status: agent.ToolOK, Bytes: 1842, Lines: 42},
				})
				s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: "Found 42 entries in /etc/nginx."})
				return s
			},
		},
		{
			name: "tool_expanded",
			build: func(w, h int) *tui.Shell {
				th := plainTheme()
				s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: w, Height: h})
				s.Chat().AppendUser("Check files in /etc/nginx")
				s.Chat().ApplyEvent(agent.Event{
					Kind: agent.EventToolStarted,
					Tool: &agent.ToolEvent{CallID: "c1", Name: "shell", Summary: "ls -la /etc/nginx", Confinement: "confined", Decision: "allow"},
				})
				s.Chat().ApplyEvent(agent.Event{
					Kind: agent.EventToolFinished,
					Tool: &agent.ToolEvent{CallID: "c1", Name: "shell", Summary: "ls -la /etc/nginx", Confinement: "confined", Decision: "allow", Status: agent.ToolOK, Bytes: 1842, Lines: 42, Truncated: true, Taint: "log_inspect:/var/log/nginx/error.log"},
				})
				s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
				return s
			},
		},
		{
			name: "tool_failed_denied",
			build: func(w, h int) *tui.Shell {
				th := plainTheme()
				s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: w, Height: h})
				s.Chat().AppendUser("Inspect service and clean root")
				s.Chat().ApplyEvent(agent.Event{
					Kind: agent.EventToolStarted,
					Tool: &agent.ToolEvent{CallID: "c1", Name: "shell", Summary: "systemctl status nginx", Confinement: "confined", Decision: "allow"},
				})
				s.Chat().ApplyEvent(agent.Event{
					Kind: agent.EventToolFinished,
					Tool: &agent.ToolEvent{CallID: "c1", Name: "shell", Summary: "systemctl status nginx", Confinement: "confined", Decision: "allow", Status: agent.ToolFailed, Detail: "exit status 1", Bytes: 128, Lines: 3},
				})
				s.Chat().ApplyEvent(agent.Event{
					Kind: agent.EventToolStarted,
					Tool: &agent.ToolEvent{CallID: "c2", Name: "shell", Summary: "rm -rf /etc/nginx", Confinement: "unconfined", Decision: "deny"},
				})
				s.Chat().ApplyEvent(agent.Event{
					Kind: agent.EventToolFinished,
					Tool: &agent.ToolEvent{CallID: "c2", Name: "shell", Summary: "rm -rf /etc/nginx", Confinement: "unconfined", Decision: "deny", Status: agent.ToolDenied, Detail: "filesystem.delete denied by extra_strict"},
				})
				return s
			},
		},
		{
			name: "tainted_unconfined",
			build: func(w, h int) *tui.Shell {
				th := plainTheme()
				st := tui.StatusInfo{
					Target:  approval.Target{Host: "prod-db-01", Environment: "prod", Verified: true},
					Sandbox: sandbox.Status{Available: false, Mechanism: "none", Reason: "Landlock unavailable"},
					Taint: []approval.TaintSource{
						{Label: "web_fetch:status.example.com"},
						{Label: "log_inspect:/var/log/app.log"},
					},
					Profile: sp.ProfileExtraStrict,
					Model:   "gpt-5",
				}
				return tui.New(tui.Options{
					Status:         st,
					InitialNotices: []string{"Sandbox unavailable (UNCONFINED): Landlock unavailable; reads require approval"},
					Theme:          &th, Width: w, Height: h,
				})
			},
		},
	}

	for _, sc := range scenarios {
		for _, sz := range sizes {
			w, h := sz[0], sz[1]
			name := fmt.Sprintf("%s_%dx%d", sc.name, w, h)
			t.Run(name, func(t *testing.T) {
				s := sc.build(w, h)
				frame := s.View()
				assertFrameBounds(t, frame, w, h)
				if strings.Contains(frame, "\x1b") {
					t.Fatalf("plain theme emitted ANSI escape sequence in %s:\n%q", name, frame)
				}
				assertGolden(t, name, frame)
			})
		}
	}
}

func TestResizeSequenceNeverOverflowsWidth(t *testing.T) {
	th := colorTheme(true)
	st := tui.StatusInfo{
		Target:  approval.Target{Host: "prod-edge-cluster-node-01.internal", Environment: "prod", Verified: true},
		Sandbox: sandbox.Status{Available: false, Mechanism: "none"},
		Taint: []approval.TaintSource{
			{Label: "log_inspect:/var/log/nginx/very-long-service-name-error.log"},
			{Label: "web_fetch:docs.example.org"},
		},
		Profile: sp.ProfileLLMAdvisor,
		Model:   "anthropic/claude-sonnet-4.6",
	}
	s := tui.New(tui.Options{Status: st, Theme: &th, Width: 100, Height: 30})
	s.Chat().AppendUser("Investigate " + strings.Repeat("longtoken", 40))
	s.Chat().ApplyEvent(agent.Event{
		Kind: agent.EventToolStarted,
		Tool: &agent.ToolEvent{CallID: "c1", Name: "shell", Summary: strings.Repeat("arg ", 60), Confinement: "confined", Decision: "allow"},
	})
	s.Chat().ApplyEvent(agent.Event{
		Kind: agent.EventToolFinished,
		Tool: &agent.ToolEvent{CallID: "c1", Name: "shell", Summary: strings.Repeat("arg ", 60), Confinement: "confined", Decision: "allow", Status: agent.ToolFailed, Detail: strings.Repeat("errdetail", 30), Bytes: 9999, Lines: 120, Truncated: true, Taint: "log_inspect:/var/log/syslog"},
	})
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: strings.Repeat("word ", 120)})
	s.Chat().ApplyEvent(agent.Event{Kind: agent.EventUsage, Usage: &provider.Usage{InputTokens: 54200, OutputTokens: 1830}})

	sequence := [][2]int{
		{120, 40}, {100, 30}, {80, 24}, {60, 20}, {50, 16}, {40, 12}, {60, 10}, {80, 24}, {100, 30},
	}
	for _, sz := range sequence {
		s.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		frame := s.View()
		assertFrameBounds(t, frame, sz[0], sz[1])
	}

	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	for _, sz := range [][2]int{{100, 30}, {60, 20}, {45, 14}} {
		s.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		assertFrameBounds(t, s.View(), sz[0], sz[1])
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEsc})
	for _, key := range []rune{'2', '3', '4'} {
		s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{key}})
		s.Update(tea.WindowSizeMsg{Width: 60, Height: 20})
		assertFrameBounds(t, s.View(), 60, 20)
	}

	sweepWidths := func(t *testing.T, s *tui.Shell) {
		t.Helper()
		for w := 40; w <= 140; w++ {
			h := 24
			if w < 60 {
				h = 18
			}
			s.Update(tea.WindowSizeMsg{Width: w, Height: h})
			assertFrameBounds(t, s.View(), w, h)
		}
	}

	modes := []struct {
		name  string
		want  string
		build func(t *testing.T, th tui.Theme) *tui.Shell
	}{
		{
			name: "connection_providers",
			want: "Connect a model",
			build: func(t *testing.T, th tui.Theme) *tui.Shell {
				home, cfgDir := privateTempHome(t)
				env := map[string]string{"ANTHROPIC_API_KEY": "placeholder-env-token"}
				return openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(env), Check: stubCheck(true, nil)}, th, 100, 30)
			},
		},
		{
			name: "connection_edit",
			want: "Save changes",
			build: func(t *testing.T, th tui.Theme) *tui.Shell {
				home, cfgDir := privateTempHome(t)
				writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "claude-haiku-4-5")
				env := map[string]string{"ANTHROPIC_API_KEY": "placeholder-env-token"}
				return openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(env), Check: stubCheck(false, anthropicModels)}, th, 100, 30)
			},
		},
		{
			name: "connection_key",
			want: "Paste key",
			build: func(t *testing.T, th tui.Theme) *tui.Shell {
				home, cfgDir := privateTempHome(t)
				writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
				s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, th, 100, 30)
				focusTop(s)
				sendKey(s, keyDown)
				sendKey(s, keyEnter)
				sendKey(s, keyUp)
				sendKey(s, runeKey("placeholder-pasted-value-0000"))
				return s
			},
		},
		{
			name: "connection_repair_parse",
			want: "Couldn't load config.yaml",
			build: func(t *testing.T, th tui.Theme) *tui.Shell {
				home, cfgDir := privateTempHome(t)
				writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "")
				if err := os.WriteFile(config.PathIn(cfgDir), []byte("version: 2\nconnections: [\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home}, th, 100, 30)
			},
		},
		{
			name: "connection_repair_validation",
			want: "not configured",
			build: func(t *testing.T, th tui.Theme) *tui.Shell {
				home, cfgDir := privateTempHome(t)
				writeRawConfig(t, cfgDir, "version: 2\nconnections:\n  anthropic:\n    provider: anthropic\n    api_key: env://ANTHROPIC_API_KEY\nmodels:\n  primary:\n    connection: anthropic\n    model: claude-sonnet-4-5\n  fast:\n    connection: spare\n    model: anthropic.claude-3-5-sonnet-20241022-v2.0\n")
				s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(map[string]string{"ANTHROPIC_API_KEY": "placeholder-env-token"}), Check: stubCheck(false, anthropicModels)}, th, 100, 30)
				focusTop(s)
				for range 3 {
					sendKey(s, keyDown)
				}
				sendKey(s, keyEnter)
				return s
			},
		},
		{
			name: "connection_model_list",
			want: "2 of 9 models",
			build: func(t *testing.T, th tui.Theme) *tui.Shell {
				home, cfgDir := privateTempHome(t)
				writeAnthropicConfig(t, cfgDir, "env://ANTHROPIC_API_KEY", "claude-haiku-4-5")
				env := map[string]string{"ANTHROPIC_API_KEY": "placeholder-env-token"}
				s := openConnectionPage(t, tui.ConfigOptions{ConfigDir: cfgDir, HomeDir: home, LookupEnv: lookupFrom(env), Check: stubCheck(false, anthropicModels)}, th, 100, 30)
				focusTop(s)
				sendKey(s, keyDown)
				sendKey(s, keyDown)
				sendKey(s, keyEnter)
				sendKey(s, runeKey("sonnet-4"))
				return s
			},
		},
		{
			name: "chat_not_connected",
			want: "Connect a model to start",
			build: func(t *testing.T, th tui.Theme) *tui.Shell {
				st := defaultStatus()
				st.Model = ""
				return tui.New(tui.Options{Status: st, StartupBlock: tui.ChatBlock{Kind: tui.ChatNotConnected}, Theme: &th, Width: 100, Height: 30})
			},
		},
		{
			name: "chat_broken",
			want: "Fix connection",
			build: func(t *testing.T, th tui.Theme) *tui.Shell {
				st := defaultStatus()
				st.Model = ""
				s := tui.New(tui.Options{Status: st, StartupBlock: tui.ChatBlock{Kind: tui.ChatBroken, Cause: "API key: ANTHROPIC_API_KEY isn't set in this process; export it or change the connection"}, Theme: &th, Width: 100, Height: 30})
				s.Chat().AppendUser("what is the uptime of this machine?")
				s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: "This machine has been up for 29 days."})
				return s
			},
		},
		{
			name: "help_modal",
			want: "Keyboard shortcuts",
			build: func(t *testing.T, th tui.Theme) *tui.Shell {
				s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 100, Height: 30})
				s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
				return s
			},
		},
	}

	for _, sc := range modes {
		for _, themeCase := range []struct {
			name string
			th   tui.Theme
		}{
			{"color", colorTheme(true)},
			{"plain", plainTheme()},
		} {
			t.Run(sc.name+"/"+themeCase.name, func(t *testing.T) {
				sh := sc.build(t, themeCase.th)
				defer sh.Close()
				if initial := ansi.Strip(sh.View()); !strings.Contains(initial, sc.want) {
					t.Fatalf("%s fixture did not render %q:\n%s", sc.name, sc.want, initial)
				}
				sweepWidths(t, sh)
			})
		}
	}
}

func TestHostileStringsSanitizedAndSecretsMasked(t *testing.T) {
	const rawSecret = "cvke-tui-test-secret-literal-99887766"
	secrets.RegisterLiteral(rawSecret)
	splitSecret := "cvke-tui-test-\x1b[31msecret-literal-99887766"

	hostile := func(label string) string {
		return label +
			"\x1b[31mRED\x1b[0m" +
			"\x1b]8;;https://evil.invalid\x07LINK\x1b]8;;\x07" +
			"\x1b]0;PWNED-TITLE\x07" +
			"\x1bPtmux;\x1b\x1b]0;TMUX\x07\x1b\\" +
			"\u202Ebidi\u2066iso\u2069" +
			"\U000E0041\U000E0042" +
			"\x00\x07\x08\r\u009b31mC1" +
			" " + rawSecret + " " + splitSecret
	}
	hugeLine := strings.Repeat("X", 5000)

	for _, tc := range []struct {
		name  string
		theme tui.Theme
		plain bool
	}{
		{"plain", plainTheme(), true},
		{"dark_color", colorTheme(true), false},
		{"light_color", colorTheme(false), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := tui.StatusInfo{
				Target:  approval.Target{Host: hostile("host"), Environment: hostile("env"), Verified: true},
				Sandbox: sandbox.Status{Available: true, Mechanism: hostile("sbx")},
				Taint:   []approval.TaintSource{{Label: hostile("taint")}},
				Profile: sp.Profile(hostile("prof")),
				Model:   hostile("model"),
			}
			s := tui.New(tui.Options{
				Status:         st,
				InitialNotices: []string{hostile("init-notice")},
				Theme:          &tc.theme,
				Width:          80,
				Height:         24,
			})
			s.Chat().AppendUser(hostile("user") + "\n" + hugeLine)
			s.Chat().ApplyEvent(agent.Event{
				Kind: agent.EventToolStarted,
				Tool: &agent.ToolEvent{
					CallID:      hostile("id1"),
					Name:        hostile("tool"),
					Summary:     hostile("sum") + " " + hugeLine,
					Confinement: hostile("conf"),
					Decision:    hostile("dec"),
				},
			})
			s.Chat().ApplyEvent(agent.Event{
				Kind: agent.EventToolFinished,
				Tool: &agent.ToolEvent{
					CallID:      hostile("id1"),
					Name:        hostile("tool"),
					Summary:     hostile("sum") + " " + hugeLine,
					Confinement: hostile("conf"),
					Decision:    hostile("dec"),
					Status:      agent.ToolFailed,
					Detail:      hostile("detail") + " " + hugeLine,
					Bytes:       5000,
					Lines:       1,
					Taint:       hostile("tooltaint"),
				},
			})
			s.Chat().ApplyEvent(agent.Event{Kind: agent.EventText, Text: hostile("assistant") + "\n" + hugeLine})
			s.Chat().ApplyEvent(agent.Event{Kind: agent.EventNotice, Text: hostile("notice")})

			checkFrame := func(label, frame string) {
				t.Helper()
				assertFrameBounds(t, frame, 80, 24)
				if tc.plain && strings.Contains(frame, "\x1b") {
					t.Errorf("%s: plain frame must contain no ESC bytes", label)
				}
				for _, bad := range []string{"\x1b]", "\x1bP", "evil.invalid", "PWNED-TITLE", "TMUX", rawSecret, "secret-literal-99887766"} {
					if strings.Contains(frame, bad) {
						t.Errorf("%s: forbidden substring %q leaked into rendered frame", label, bad)
					}
				}
				stripped := ansi.Strip(frame)
				for _, r := range stripped {
					if r == '\n' {
						continue
					}
					if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
						t.Errorf("%s: control rune U+%04X survived sanitization", label, r)
					}
					if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x061C || r == 0x200E || r == 0x200F {
						t.Errorf("%s: bidi rune U+%04X survived sanitization", label, r)
					}
					if r >= 0xE0000 && r <= 0xE007F {
						t.Errorf("%s: unicode tag rune U+%04X survived sanitization", label, r)
					}
					if unicode.IsControl(r) {
						t.Errorf("%s: unicode control U+%04X survived sanitization", label, r)
					}
				}
			}

			checkFrame("collapsed", s.View())
			s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
			checkFrame("expanded", s.View())
		})
	}
}

func TestPlainEnvironmentDetection(t *testing.T) {
	t.Run("NO_COLOR", func(t *testing.T) {
		t.Setenv("NO_COLOR", "1")
		t.Setenv("TERM", "xterm-256color")
		if !tui.PlainEnvironment() {
			t.Fatal("expected PlainEnvironment() true when NO_COLOR is set")
		}
	})
	t.Run("TERM_dumb", func(t *testing.T) {
		t.Setenv("TERM", "dumb")
		prev, had := os.LookupEnv("NO_COLOR")
		_ = os.Unsetenv("NO_COLOR")
		t.Cleanup(func() {
			if had {
				_ = os.Setenv("NO_COLOR", prev)
			}
		})
		if !tui.PlainEnvironment() {
			t.Fatal("expected PlainEnvironment() true when TERM=dumb")
		}
	})
}

func TestToolRowKeepsStatusWhenClipped(t *testing.T) {
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Width: 60, Height: 20})
	path := "touch /private/var/folders/y1/m5v9ft3n0r1_3cdtttc40cxh0000gn/T/work/newfile"
	tool := &agent.ToolEvent{CallID: "c1", Name: "shell", Summary: path, Confinement: "confined", Decision: "allow"}
	s.Chat().ApplyEvent(agent.Event{Kind: agent.EventToolStarted, Tool: tool})
	done := *tool
	done.Status, done.Detail = agent.ToolRefused, "write outside the working directory"
	s.Chat().ApplyEvent(agent.Event{Kind: agent.EventToolFinished, Tool: &done})
	frame := s.View()
	for _, line := range strings.Split(frame, "\n") {
		if strings.Contains(line, "shell") {
			if !strings.Contains(line, "▸ ✗") || !strings.Contains(line, "· refused") {
				t.Fatalf("tool row hides its status: %q", line)
			}
			return
		}
	}
	t.Fatalf("no tool row in frame:\n%s", frame)
}

func TestSafeLineKeepsSecretReferenceErrors(t *testing.T) {
	input := `build provider for connection "anthropic": API key env://ANTHROPIC_API_KEY: environment variable ANTHROPIC_API_KEY is not set; export ANTHROPIC_API_KEY or change this secret_ref to file://, exec://, or keychain://`
	if got := tui.SafeLine(input); got != input {
		t.Errorf("SafeLine() = %q, want %q", got, input)
	}
}
