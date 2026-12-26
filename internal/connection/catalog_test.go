// Tests the provider catalog, environment key detection, and connection state labels.

package connection

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestProvidersOrderAndCopy(t *testing.T) {
	got := Providers()
	wantIDs := []string{"openai", "anthropic", "openrouter", "lmstudio", "ollama"}
	var gotIDs []string
	for _, p := range got {
		gotIDs = append(gotIDs, p.ID)
	}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("Providers() IDs = %v, want %v", gotIDs, wantIDs)
	}

	want := []Provider{
		{
			ID:              "openai",
			Label:           "OpenAI API",
			Description:     "API key, or any OpenAI-compatible gateway",
			EnvVar:          "OPENAI_API_KEY",
			EditableBaseURL: true,
		},
		{
			ID:          "anthropic",
			Label:       "Anthropic API",
			Description: "API key from the Anthropic console",
			EnvVar:      "ANTHROPIC_API_KEY",
		},
		{
			ID:          "openrouter",
			Label:       "OpenRouter",
			Description: "One API key for many providers",
			EnvVar:      "OPENROUTER_API_KEY",
		},
		{
			ID:              "lmstudio",
			Label:           "LM Studio",
			Description:     "Local server on this machine. No key.",
			DefaultBaseURL:  "http://localhost:1234/v1",
			Keyless:         true,
			EditableBaseURL: true,
		},
		{
			ID:              "ollama",
			Label:           "Ollama",
			Description:     "Local models on port 11434. No key.",
			DefaultBaseURL:  "http://localhost:11434/v1",
			Keyless:         true,
			EditableBaseURL: true,
		},
	}

	for i, w := range want {
		p := got[i]
		if p.Label != w.Label || p.Description != w.Description || p.EnvVar != w.EnvVar ||
			p.DefaultBaseURL != w.DefaultBaseURL || p.Keyless != w.Keyless || p.EditableBaseURL != w.EditableBaseURL {
			t.Errorf("provider %q = %+v, want fields matching %+v", p.ID, p, w)
		}
		lowerDesc := strings.ToLower(p.Description)
		if strings.Contains(lowerDesc, "your") || strings.Contains(p.Description, "!") {
			t.Errorf("provider %q description violates copy rules: %q", p.ID, p.Description)
		}
		lowerLabel := strings.ToLower(p.Label)
		if strings.Contains(lowerLabel, "your") || strings.Contains(p.Label, "!") {
			t.Errorf("provider %q label violates copy rules: %q", p.ID, p.Label)
		}
	}

	got[0].Label = "mutated"
	if Providers()[0].Label != "OpenAI API" {
		t.Fatalf("Providers() returned shared slice backing array")
	}

	for _, id := range wantIDs {
		p, ok := ProviderByID(id)
		if !ok || p.ID != id {
			t.Fatalf("ProviderByID(%q) = (%+v, %v), want found", id, p, ok)
		}
	}

	codex, ok := ProviderByID("codex")
	if !ok {
		t.Fatalf("ProviderByID(\"codex\") = not found, want found")
	}
	if codex.ID != "codex" || codex.Label != "ChatGPT via Codex CLI login" || codex.Description != "Replaced by Sign in with ChatGPT soon" {
		t.Fatalf("ProviderByID(\"codex\") = %+v", codex)
	}
	if strings.Contains(strings.ToLower(codex.Description), "your") || strings.Contains(codex.Description, "!") {
		t.Fatalf("codex description violates copy rules: %q", codex.Description)
	}

	if _, ok := ProviderByID("unknown"); ok {
		t.Fatalf("ProviderByID(\"unknown\") = found, want false")
	}
}

func TestDetectEnvKeys(t *testing.T) {
	env := map[string]string{
		"ANTHROPIC_API_KEY":  "x123456",
		"OPENAI_API_KEY":     "",
		"OPENROUTER_API_KEY": "   ",
	}
	lookup := func(key string) (string, bool) {
		v, ok := env[key]
		return v, ok
	}

	got := DetectEnvKeys(lookup)
	want := map[string]bool{"anthropic": true}
	if !maps.Equal(got, want) {
		t.Fatalf("DetectEnvKeys() = %v, want %v", got, want)
	}
}

func TestStateLabels(t *testing.T) {
	cases := []struct {
		state State
		label string
		tone  Tone
	}{
		{NotSetUp, "Not set up", ToneMuted},
		{SavedNotChecked, "Saved, not checked", ToneWarn},
		{Checking, "Checking", ToneMuted},
		{KeyWorks, "Key works", ToneOK},
		{Rejected, "Rejected", ToneDanger},
		{Unreachable, "Not reachable", ToneWarn},
		{Working, "Working", ToneOK},
		{Broken, "Can't connect", ToneDanger},
	}

	for _, tc := range cases {
		if got := tc.state.Label(); got != tc.label {
			t.Errorf("State(%d).Label() = %q, want %q", tc.state, got, tc.label)
		}
		if got := tc.state.Tone(); got != tc.tone {
			t.Errorf("State(%d).Tone() = %d, want %d", tc.state, got, tc.tone)
		}
	}
}
