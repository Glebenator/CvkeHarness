// Tests onboarding key choices for local and ChatGPT subscription providers.

package tui

import (
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/glebenator/cvkeharness/config"
	"github.com/muesli/termenv"
)

func TestLocalProviderDefaultsToNoKey(t *testing.T) {
	v := NewOnboardingView(OnboardingOptions{ConfigDir: t.TempDir(), OS: "darwin"})
	for i, p := range providerPresets {
		if p.Local {
			v.provIdx = i
		}
	}
	if got := v.refChoices()[0]; got != refNone {
		t.Fatalf("first key choice for a local provider = %v, want no key", got)
	}
}

func TestChatGPTSubscriptionChoiceNeedsNoKey(t *testing.T) {
	home := t.TempDir()
	r := lipgloss.NewRenderer(io.Discard)
	r.SetColorProfile(termenv.Ascii)
	v := NewOnboardingView(OnboardingOptions{
		ConfigDir: filepath.Join(home, config.DirName), HomeDir: home, OS: "darwin", Theme: NewTheme(true, r),
		LookupEnv: func(string) (string, bool) { return "", false },
	})
	login := -1
	for i, p := range providerPresets {
		if p.Login {
			login = i
		}
	}
	if login < 0 {
		t.Fatal("no ChatGPT subscription choice")
	}
	v.selectProvider(login)
	if got := v.refChoices(); len(got) != 1 || got[0] != refLogin || v.refKind != refLogin {
		t.Fatalf("key choices = %v, kind = %v", got, v.refKind)
	}
	v.step = stepSecretRef
	frame := v.View(100, 30)
	for _, want := range []string{"Your ChatGPT sign-in", "Not ready: No Codex CLI login found", "codex login"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("sign-in step lacks %q:\n%s", want, frame)
		}
	}
	v.primaryModel = "fixture-model"
	cfg, err := v.BuildConfig()
	if err != nil {
		t.Fatal(err)
	}
	conn := cfg.Connections[config.ProviderCodex]
	if conn.Provider != config.ProviderCodex || !conn.APIKey.IsZero() || conn.BaseURL != "" {
		t.Fatalf("connection = %+v", conn)
	}
	if err := cfg.CheckReady(); err != nil {
		t.Fatal(err)
	}
	v.selectProvider(0)
	if v.refKind != refEnv {
		t.Fatalf("key choice after switching back = %v", v.refKind)
	}
}
