// Defines the provider catalog, lookup by ID, and environment API key detection.

package connection

import (
	"os"
	"runtime"
	"slices"
	"strings"
)

const codexID = "codex"

type Provider struct {
	ID              string
	Label           string
	Description     string
	EnvVar          string
	DefaultBaseURL  string
	HintModel       string
	Keyless         bool
	EditableBaseURL bool
}

var catalog = []Provider{
	{
		ID:          codexID,
		Label:       "ChatGPT plan",
		Description: "Uses your ChatGPT plan through the Codex login. No API key.",
	},
	{
		ID:              "openai",
		Label:           "OpenAI API",
		Description:     "API key, or any OpenAI-compatible gateway",
		EnvVar:          "OPENAI_API_KEY",
		HintModel:       "gpt-4o",
		EditableBaseURL: true,
	},
	{
		ID:          "anthropic",
		Label:       "Anthropic API",
		Description: "API key from the Anthropic console",
		EnvVar:      "ANTHROPIC_API_KEY",
		HintModel:   "claude-sonnet-4-20250514",
	},
	{
		ID:          "openrouter",
		Label:       "OpenRouter",
		Description: "One API key for many providers",
		EnvVar:      "OPENROUTER_API_KEY",
		HintModel:   "anthropic/claude-sonnet-4.6",
	},
	{
		ID:              "lmstudio",
		Label:           "LM Studio",
		Description:     "Local server on this machine. No key.",
		DefaultBaseURL:  "http://localhost:1234/v1",
		HintModel:       "local-model",
		Keyless:         true,
		EditableBaseURL: true,
	},
	{
		ID:              "ollama",
		Label:           "Ollama",
		Description:     "Local models on port 11434. No key.",
		DefaultBaseURL:  "http://localhost:11434/v1",
		HintModel:       "model:tag",
		Keyless:         true,
		EditableBaseURL: true,
	},
}

func Providers() []Provider { return providersFor(runtime.GOOS) }

func providersFor(goos string) []Provider {
	return slices.DeleteFunc(slices.Clone(catalog), func(p Provider) bool { return goos == "windows" && p.ID == codexID })
}

func ProviderByID(id string) (Provider, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	for _, p := range catalog {
		if p.ID == norm {
			return p, true
		}
	}
	return Provider{}, false
}

func DetectEnvKeys(lookup func(string) (string, bool)) map[string]bool {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	found := make(map[string]bool)
	for _, p := range catalog {
		if p.EnvVar == "" {
			continue
		}
		if val, ok := lookup(p.EnvVar); ok && strings.TrimSpace(val) != "" {
			found[p.ID] = true
		}
	}
	return found
}
