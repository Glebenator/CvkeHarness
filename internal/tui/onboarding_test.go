package tui_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/tui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func privateTempHome(t *testing.T) (home, cfgDir string) {
	t.Helper()
	base := t.TempDir()
	if !chainIsPrivate(base) {
		userHome, err := os.UserHomeDir()
		if err != nil {
			t.Skipf("no private temp home: %v", err)
		}
		base, err = os.MkdirTemp(userHome, ".cvkeharness-tuitest-")
		if err != nil {
			t.Skipf("no private temp home: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(base) })
		if !chainIsPrivate(base) {
			t.Skipf("neither temp nor home has a private ancestor chain")
		}
	}
	return base, filepath.Join(base, config.DirName)
}

// driveCmd executes a tea.Cmd synchronously (unpacking tea.BatchMsg recursively)
// and feeds every resulting message back into s, skipping ApprovalModal timer ticks.
func driveCmd(s *tui.Shell, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	msg := cmd()
	if msg == nil {
		return
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			driveCmd(s, sub)
		}
		return
	}
	_, next := s.Update(msg)
	if _, isOpenApproval := msg.(tui.OpenApprovalMsg); isOpenApproval {
		return // next is ApprovalModal's 1s countdown tea.Tick
	}
	if next != nil {
		driveCmd(s, next)
	}
}

func sendKey(s *tui.Shell, k tea.KeyMsg) {
	_, cmd := s.Update(k)
	driveCmd(s, cmd)
}

func stubDoctorOK(home, cfgDir string) func(context.Context, bool) doctor.Report {
	return func(ctx context.Context, noResolve bool) doctor.Report {
		return doctor.Run(ctx, doctor.Options{
			ConfigDir: cfgDir,
			HomeDir:   home,
			OS:        "darwin",
			Arch:      "arm64",
			NoResolve: noResolve,
			SandboxStatus: func() sandbox.Status {
				return sandbox.Status{Available: true, Mechanism: "seatbelt", Version: "darwin 25.5.0"}
			},
			Privileges:  func() doctor.HostPrivileges { return doctor.HostPrivileges{EUID: 501} },
			SocketProbe: func(string) bool { return false },
			TCPProbe:    func(string) bool { return false },
			LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
			TrustedPath: func() []string { return []string{"/usr/bin", "/bin"} },
		})
	}
}

func TestOnboardingHappyPathEndToEnd(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	clk := newFakeClock()
	th := plainTheme()
	const envSecret = "sk-or-v1-must-never-appear-in-config-998877665544332211"
	// The doctor resolves env:// against the process environment.
	t.Setenv("OPENROUTER_API_KEY", envSecret)
	lookup := func(name string) (string, bool) {
		if name == "OPENROUTER_API_KEY" {
			return envSecret, true
		}
		return "", false
	}

	ov := tui.NewOnboardingView(tui.OnboardingOptions{
		Theme:         th,
		ConfigDir:     cfgDir,
		HomeDir:       home,
		OS:            "darwin",
		Now:           clk.Now,
		LookupEnv:     lookup,
		SandboxStatus: func() sandbox.Status { return sandbox.Status{Available: true, Mechanism: "seatbelt"} },
		RunDoctor:     stubDoctorOK(home, cfgDir),
	})
	s := tui.New(tui.Options{
		Status: defaultStatus(),
		Views:  map[tui.ViewID]tui.View{tui.ViewChat: ov},
		Theme:  &th,
		Now:    clk.Now,
		Width:  100,
		Height: 30,
	})

	// Step 1: pick OpenRouter (down once from openai).
	sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	// Step 2: env://OPENROUTER_API_KEY should show "currently set" and never leak secret.
	step2Frame := s.View()
	if !strings.Contains(step2Frame, "env://OPENROUTER_API_KEY") || !strings.Contains(step2Frame, "currently set") {
		t.Fatalf("step 2 missing default env ref / status:\n%s", step2Frame)
	}
	if strings.Contains(step2Frame, envSecret) {
		t.Fatal("step 2 leaked secret value")
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	// Step 3: enter Primary model and optional Fast model.
	sendRunes(s, "anthropic/claude-sonnet-4.6")
	sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
	sendRunes(s, "anthropic/claude-haiku-4.5")
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	// Step 4: security profile (default reasonable) + live sandbox status.
	step4Frame := s.View()
	if !strings.Contains(step4Frame, "reasonable (recommended)") || !strings.Contains(step4Frame, "confined (seatbelt)") {
		t.Fatalf("step 4 missing default profile or sandbox line:\n%s", step4Frame)
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	// Step 5: review screen shows exact YAML; nothing written yet.
	reviewFrame := s.View()
	for _, want := range []string{"Setup · Step 5 of 5", "version: 2", "provider: openrouter", "api_key: env://OPENROUTER_API_KEY", "model: anthropic/claude-sonnet-4.6", "model: anthropic/claude-haiku-4.5", "profile: reasonable"} {
		if !strings.Contains(reviewFrame, want) {
			t.Fatalf("review frame missing %q:\n%s", want, reviewFrame)
		}
	}
	if _, err := os.Stat(config.PathIn(cfgDir)); !os.IsNotExist(err) {
		t.Fatalf("config written before final confirmation: %v", err)
	}

	// Confirm save -> writes 0600 file, runs doctor, lands in Chat view.
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	cfgPath := config.PathIn(cfgDir)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("config not written: %v", err)
	}
	if strings.Contains(string(raw), envSecret) {
		t.Fatalf("config.yaml contains raw secret value!")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("config.yaml mode = %o, want 0600", fi.Mode().Perm())
		}
		dfi, err := os.Stat(cfgDir)
		if err != nil {
			t.Fatal(err)
		}
		if dfi.Mode().Perm() != 0o700 {
			t.Fatalf("config dir mode = %o, want 0700", dfi.Mode().Perm())
		}
	}
	loaded, err := config.LoadFromDir(cfgDir)
	if err != nil {
		t.Fatalf("config.LoadFromDir failed: %v", err)
	}
	if err := loaded.CheckReady(); err != nil {
		t.Fatalf("CheckReady failed: %v", err)
	}
	if s.ActiveView() != tui.ViewChat || strings.Contains(s.View(), "Setup · Step") || strings.Contains(s.View(), "doctor found") {
		t.Fatalf("expected to land in Chat view after clean doctor; got:\n%s", s.View())
	}
}

// n7: the onboarding doctor resolves an env:// key, so an unset variable is
// reported with its fix instead of passing and then blocking Chat.
func TestOnboardingDoctorReportsUnsetEnvKey(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	th := plainTheme()
	ov := tui.NewOnboardingView(tui.OnboardingOptions{
		Theme: th, ConfigDir: cfgDir, HomeDir: home, OS: "darwin",
		LookupEnv:     func(string) (string, bool) { return "", false },
		SandboxStatus: func() sandbox.Status { return sandbox.Status{Available: true, Mechanism: "seatbelt"} },
		RunDoctor:     stubDoctorOK(home, cfgDir),
	})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewChat: ov}, Theme: &th, Width: 100, Height: 30})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // OpenAI
	sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
	sendRunes(s, "CVKE_ONBOARDING_TEST_UNSET_KEY")
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	sendRunes(s, "gpt-test")
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // profile
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // write
	frame := s.View()
	if !strings.Contains(frame, "doctor found 1 problem") || !strings.Contains(frame, "CVKE_ONBOARDING_TEST_UNSET_KEY is not set") ||
		!strings.Contains(frame, "Next: Export CVKE_ONBOARDING_TEST_UNSET_KEY") {
		t.Fatalf("doctor result does not report the unset key:\n%s", frame)
	}
}

func TestOnboardingRefusesPastedKeyAndValidatesFileRef(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	th := plainTheme()
	ov := tui.NewOnboardingView(tui.OnboardingOptions{
		Theme:     th,
		ConfigDir: cfgDir,
		HomeDir:   home,
		OS:        "darwin",
		LookupEnv: func(string) (string, bool) { return "", false },
	})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewChat: ov}, Theme: &th, Width: 100, Height: 30})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // Step 2

	// Clear default env var and paste a key-shaped string.
	sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
	const pastedKey = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(pastedKey), Paste: true})
	frame := s.View()
	if strings.Contains(frame, pastedKey) {
		t.Fatalf("pasted API key was not cleared from UI:\n%s", frame)
	}
	if !strings.Contains(frame, "never stores raw keys") {
		t.Fatalf("expected kind refusal message:\n%s", frame)
	}

	// Switch to file:// and test relative path validation + chmod 600 hint.
	sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
	sendRunes(s, "relative/key.txt")
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(s.View(), "absolute path") || !strings.Contains(s.View(), "chmod 600") {
		t.Fatalf("expected absolute path error and chmod 600 guidance:\n%s", s.View())
	}
	sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
	sendRunes(s, filepath.Join(home, "openai.key"))
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(s.View(), "Setup · Step 3 of 5") {
		t.Fatalf("valid file:// ref should advance to step 3:\n%s", s.View())
	}
}

func TestOnboardingBackNavigationPreservesStateAndCancelWritesNothing(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	th := plainTheme()
	ov := tui.NewOnboardingView(tui.OnboardingOptions{
		Theme: th, ConfigDir: cfgDir, HomeDir: home, OS: "darwin",
		LookupEnv: func(string) (string, bool) { return "", false },
	})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewChat: ov}, Theme: &th, Width: 100, Height: 30})

	// Step 1: pick OpenRouter, set custom Base URL.
	sendKey(s, tea.KeyMsg{Type: tea.KeyDown})                      // focus openrouter
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(" ")}) // select it
	for i := 0; i < 3; i++ {
		sendKey(s, tea.KeyMsg{Type: tea.KeyDown}) // focus base URL
	}
	sendRunes(s, "https://gateway.example.com/v1")
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	// Step 2: custom env var name.
	sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
	sendRunes(s, "MY_CUSTOM_KEY")
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	// Step 3: primary & fast models.
	sendRunes(s, "model-primary")
	sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
	sendRunes(s, "model-fast")
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	// Step 4: choose llm_advisor (down once from reasonable).
	sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})

	// Now at Step 5; go back all the way to Step 1 and forward again.
	for i := 0; i < 4; i++ {
		sendKey(s, tea.KeyMsg{Type: tea.KeyEsc})
	}
	if !strings.Contains(s.View(), "Setup · Step 1 of 5") {
		t.Fatalf("expected Step 1 after 4 Esc presses:\n%s", s.View())
	}
	for i := 0; i < 4; i++ {
		sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	}
	review := s.View()
	for _, want := range []string{"gateway.example.com/v1", "env://MY_CUSTOM_KEY", "model-primary", "model-fast", "llm_advisor"} {
		if !strings.Contains(review, want) {
			t.Fatalf("back-navigation lost %q:\n%s", want, review)
		}
	}

	// Cancel all the way out: nothing written.
	for i := 0; i < 5; i++ {
		sendKey(s, tea.KeyMsg{Type: tea.KeyEsc})
	}
	if _, err := os.Stat(cfgDir); !os.IsNotExist(err) {
		t.Fatalf("cancel should write nothing, but %s exists (err=%v)", cfgDir, err)
	}
}

func TestOnboardingExistingAndNonV2ConfigBranches(t *testing.T) {
	for _, tc := range []struct {
		name      string
		initial   string
		wantText  string
		wantNonV2 bool
	}{
		{
			name:      "non_v2_config",
			initial:   "provider: openai\napi_keys:\n  openai: raw-v1-thing\nsafety_mode: strict\n",
			wantText:  "This file is not a v2 config",
			wantNonV2: true,
		},
		{
			name:     "existing_v2_incomplete",
			initial:  "version: 2\nconnections: {}\nmodels: {}\nsecurity:\n  version: 2\n  profile: reasonable\n",
			wantText: "A configuration file already exists",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := config.PathIn(cfgDir)
			if err := os.WriteFile(cfgPath, []byte(tc.initial), 0o600); err != nil {
				t.Fatal(err)
			}
			clk := newFakeClock()
			th := plainTheme()
			ov := tui.NewOnboardingView(tui.OnboardingOptions{
				Theme: th, ConfigDir: cfgDir, HomeDir: home, OS: "darwin", Now: clk.Now,
				LookupEnv: func(string) (string, bool) { return "", false },
				RunDoctor: stubDoctorOK(home, cfgDir),
			})
			s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewChat: ov}, Theme: &th, Now: clk.Now, Width: 100, Height: 30})
			if !strings.Contains(s.View(), tc.wantText) {
				t.Fatalf("expected %q on existing-config screen:\n%s", tc.wantText, s.View())
			}

			// Approve replace, complete wizard, confirm write.
			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // pre-step -> step 1
			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // step 1 -> step 2 (openai)
			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // step 2 -> step 3 (OPENAI_API_KEY)
			sendRunes(s, "gpt-4o")
			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // step 3 -> step 4
			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // step 4 -> step 5

			// Still untouched before final confirm.
			before, _ := os.ReadFile(cfgPath)
			if string(before) != tc.initial {
				t.Fatal("existing file modified before final confirmation")
			}

			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // save!

			bakPath := filepath.Join(cfgDir, "config.yaml.bak-20261126-120000")
			bakBytes, err := os.ReadFile(bakPath)
			if err != nil {
				t.Fatalf("expected timestamped backup %s: %v", bakPath, err)
			}
			if string(bakBytes) != tc.initial {
				t.Fatalf("backup content mismatch: got %q", string(bakBytes))
			}
			loaded, err := config.LoadFromDir(cfgDir)
			if err != nil || loaded.CheckReady() != nil {
				t.Fatalf("new config invalid: load=%v ready=%v", err, loaded.CheckReady())
			}
		})
	}
}

func TestOnboardingStaysOnDoctorWhenProblemsExist(t *testing.T) {
	home, cfgDir := privateTempHome(t)
	th := plainTheme()
	ov := tui.NewOnboardingView(tui.OnboardingOptions{
		Theme: th, ConfigDir: cfgDir, HomeDir: home, OS: "darwin",
		LookupEnv: func(string) (string, bool) { return "", false },
		RunDoctor: func(context.Context, bool) doctor.Report {
			return doctor.Report{
				Platform: "darwin/arm64",
				Summary:  doctor.Summary{OK: 4, Problems: 1},
				Checks: []doctor.Check{{
					Group: "Sandbox", ID: "sandbox.mechanism", Name: "Mechanism",
					Status: doctor.StatusProblem, Message: "sandbox unavailable", NextStep: "Enable Landlock.",
				}},
			}
		},
	})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewChat: ov}, Theme: &th, Width: 100, Height: 30})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	sendRunes(s, "gpt-4o")
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter}) // save -> stays on doctor result

	frame := s.View()
	if !strings.Contains(frame, "doctor found 1 problem") || !strings.Contains(frame, "Enable Landlock.") {
		t.Fatalf("expected wizard to stay on doctor problems with next step:\n%s", frame)
	}
}

func TestOnboardingGoldenSnapshots(t *testing.T) {
	sizes := [][2]int{{100, 30}, {80, 24}}
	for _, sz := range sizes {
		w, h := sz[0], sz[1]
		home, cfgDir := privateTempHome(t)
		th := plainTheme()
		clk := newFakeClock()
		ov := tui.NewOnboardingView(tui.OnboardingOptions{
			Theme: th, ConfigDir: cfgDir, HomeDir: home, OS: "darwin", Now: clk.Now,
			LookupEnv:     func(name string) (string, bool) { return "", false },
			SandboxStatus: func() sandbox.Status { return sandbox.Status{Available: true, Mechanism: "seatbelt"} },
		})
		s := tui.New(tui.Options{
			Status: tui.StatusInfo{Target: defaultStatus().Target, Sandbox: sandbox.Status{Available: true, Mechanism: "seatbelt"}, Profile: sp.ProfileReasonable},
			Views:  map[tui.ViewID]tui.View{tui.ViewChat: ov},
			Theme:  &th, Now: clk.Now, Width: w, Height: h,
		})
		// Step 1 -> OpenRouter -> Step 2.
		sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
		sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
		frame2 := s.View()
		assertFrameBounds(t, frame2, w, h)
		assertGolden(t, fmt.Sprintf("onboarding_step2_%dx%d", w, h), frame2)

		// Step 2 -> Step 3 (models) -> Step 4 (reasonable) -> Step 5 (review).
		sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
		sendRunes(s, "anthropic/claude-sonnet-4.6")
		sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
		sendRunes(s, "anthropic/claude-haiku-4.5")
		sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
		sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
		frame5 := s.View()
		assertFrameBounds(t, frame5, w, h)
		assertGolden(t, fmt.Sprintf("onboarding_review_%dx%d", w, h), frame5)
	}
}

// Keep unused time import out if needed.
var _ = time.Second

// onboardingAtSecretStep opens the wizard at step 2 (env:// selected, the
// field pre-filled with OPENAI_API_KEY).
func onboardingAtSecretStep(t *testing.T) (*tui.Shell, string, string) {
	t.Helper()
	home, cfgDir := privateTempHome(t)
	th := plainTheme()
	ov := tui.NewOnboardingView(tui.OnboardingOptions{
		Theme: th, ConfigDir: cfgDir, HomeDir: home, OS: "darwin",
		LookupEnv: func(string) (string, bool) { return "", false },
	})
	s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewChat: ov}, Theme: &th, Width: 100, Height: 30})
	sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(s.View(), "env://OPENAI_API_KEY") {
		t.Fatalf("expected pre-filled env name:\n%s", s.View())
	}
	return s, home, cfgDir
}

func pasteKey(s *tui.Shell, text string) {
	sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text), Paste: true})
}

// TestOnboardingPasteBypassesRefused covers the reviewer's three I1 probes.
func TestOnboardingPasteBypassesRefused(t *testing.T) {
	const key = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"
	groq := "gsk_" + strings.Repeat("Ab3dE6gH9jK2mN5pQ8sT", 3)

	t.Run("paste onto pre-filled env name", func(t *testing.T) {
		s, _, _ := onboardingAtSecretStep(t)
		pasteKey(s, key)
		frame := s.View()
		if strings.Contains(frame, "abcdefghij") || !strings.Contains(frame, "never stores raw keys") {
			t.Fatalf("pasted key kept in the env field:\n%s", frame)
		}
		// A name-shaped paste replaces the field instead of appending.
		pasteKey(s, "MY_PROVIDER_KEY")
		if frame := s.View(); !strings.Contains(frame, "env://MY_PROVIDER_KEY_") || strings.Contains(frame, "OPENAI_API_KEYMY") {
			t.Fatalf("paste did not replace the env name:\n%s", frame)
		}
		// A non-name paste is refused even without a known key shape.
		pasteKey(s, "my provider key")
		if frame := s.View(); strings.Contains(frame, "my provider key") || !strings.Contains(frame, "Paste only the variable name") {
			t.Fatalf("non-name paste accepted:\n%s", frame)
		}
		// Typed input obeys the same pattern at validation.
		sendRunes(s, "lower_case")
		sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
		if frame := s.View(); strings.Contains(frame, "Step 3 of 5") || !strings.Contains(frame, "start with a capital letter") {
			t.Fatalf("typed invalid env name accepted:\n%s", frame)
		}
	})

	t.Run("unlisted key shapes", func(t *testing.T) {
		for _, tok := range []string{groq, "9f86d081884c7d659a2feaa0c55ad015", "AKIAZ7Q3XK2M4N5P6R8T"} {
			s, _, _ := onboardingAtSecretStep(t)
			sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
			pasteKey(s, tok)
			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
			if frame := s.View(); strings.Contains(frame, tok[:12]) || strings.Contains(frame, "Step 3 of 5") {
				t.Fatalf("token %q accepted as an env name:\n%s", tok[:8], frame)
			}
			// Typed one character at a time it is refused too.
			sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
			sendRunes(s, tok)
			if frame := s.View(); strings.Contains(frame, tok[:16]) {
				t.Fatalf("typed token %q kept:\n%s", tok[:8], frame)
			}
		}
	})

	t.Run("file and keychain fields, newline and length tricks", func(t *testing.T) {
		s, home, _ := onboardingAtSecretStep(t)
		sendKey(s, tea.KeyMsg{Type: tea.KeyDown}) // file://
		// A key after a newline (stripped later) or past the 256-byte cap.
		for _, raw := range []string{home + "\n" + key, strings.Repeat("a", 300) + key, "/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY+abc9"} {
			sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
			pasteKey(s, raw)
			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
			if frame := s.View(); strings.Contains(frame, "abcdefghij") || strings.Contains(frame, "K7MDENG") || strings.Contains(frame, "Step 3 of 5") {
				t.Fatalf("file field accepted %q:\n%s", raw[:10], frame)
			}
		}
		sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
		pasteKey(s, home+"/keys\n")
		if frame := s.View(); !strings.Contains(frame, "Paste a single line") {
			t.Fatalf("multi-line path paste accepted:\n%s", frame)
		}
		sendKey(s, tea.KeyMsg{Type: tea.KeyDown}) // keychain://
		for _, raw := range []string{"svc/" + groq, "dGhpcyBpcyBub3QgYSByZWFs/IGtleSAxMjM0NQ==", "my service/acct"} {
			sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
			pasteKey(s, raw)
			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
			if frame := s.View(); strings.Contains(frame, "Step 3 of 5") {
				t.Fatalf("keychain field accepted %q:\n%s", raw, frame)
			}
		}
		sendKey(s, tea.KeyMsg{Type: tea.KeyCtrlU})
		sendRunes(s, "cvkeharness/openai")
		sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
		if frame := s.View(); !strings.Contains(frame, "Step 3 of 5") {
			t.Fatalf("valid keychain ref refused:\n%s", frame)
		}
	})
}

// I6: moving down to the Base URL field moves focus only, so a gateway user
// keeps the provider they chose instead of landing on the last one.
func TestOnboardingBaseURLKeepsSelectedProvider(t *testing.T) {
	for _, tc := range []struct {
		name   string
		keys   func(s *tui.Shell)
		envVar string
	}{
		{"default", func(*tui.Shell) {}, "env://OPENAI_API_KEY"},
		{"space selects", func(s *tui.Shell) {
			sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
			sendKey(s, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(" ")})
			sendKey(s, tea.KeyMsg{Type: tea.KeyUp})
		}, "env://OPENROUTER_API_KEY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, cfgDir := privateTempHome(t)
			th := plainTheme()
			ov := tui.NewOnboardingView(tui.OnboardingOptions{
				Theme: th, ConfigDir: cfgDir, HomeDir: home, OS: "darwin",
				LookupEnv: func(string) (string, bool) { return "", false },
			})
			s := tui.New(tui.Options{Status: defaultStatus(), Views: map[tui.ViewID]tui.View{tui.ViewChat: ov}, Theme: &th, Width: 100, Height: 30})
			tc.keys(s)
			for range 6 { // past every provider to the Base URL field
				sendKey(s, tea.KeyMsg{Type: tea.KeyDown})
			}
			if frame := s.View(); !strings.Contains(frame, "▸ Base URL for") {
				t.Fatalf("Base URL not focused:\n%s", frame)
			}
			sendRunes(s, "https://gateway.example.com/v1")
			sendKey(s, tea.KeyMsg{Type: tea.KeyEnter})
			if frame := s.View(); !strings.Contains(frame, "Setup · Step 2 of 5") || !strings.Contains(frame, tc.envVar) {
				t.Fatalf("selected provider lost, want %s:\n%s", tc.envVar, frame)
			}
		})
	}
}
