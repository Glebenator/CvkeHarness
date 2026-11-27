package tui

import (
	"strings"
	"testing"
)

// fakeToken builds a deterministic high-entropy-looking string of n
// characters from alphabet (test data only, not a real credential).
func fakeToken(alphabet string, n int) string {
	var b strings.Builder
	x := uint32(2463534242)
	for range n {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b.WriteByte(alphabet[int(x%uint32(len(alphabet)))])
	}
	return b.String()
}

func TestLooksLikeToken(t *testing.T) {
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	positives := map[string]string{
		"groq":          "gsk_" + fakeToken(alnum, 52),
		"xai":           "xai-" + fakeToken(alnum, 80),
		"hex32":         fakeToken("0123456789abcdef", 32),
		"aws access id": "AKIAZ7Q3XK2M4N5P6R8T",
		"aws secret":    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"github":        "ghp_" + fakeToken(alnum, 36),
		"google":        "AIzaSyDdI0hCZtE6vySjMm-WEfRq3CPzqKqqsHI",
		"base64 blob":   "dGhpcyBpcyBub3QgYSByZWFsIGtleSAxMjM0NQ==",
		"url query":     "https://gateway.example.com/v1?key=" + fakeToken(alnum, 32),
	}
	for name, s := range positives {
		if !looksLikeToken(s) {
			t.Errorf("%s: %q not flagged", name, s)
		}
	}
	negatives := []string{
		"OPENAI_API_KEY", "OPENROUTER_API_KEY", "MY_COMPANY_PRODUCTION_OPENROUTER_KEY_2",
		"/Users/alice/.config/cvkeharness/openai.key", "/etc/cvkeharness/keys/anthropic-prod",
		"/Users/Alice/Secrets/OpenAIKey2024", "com.example.cvkeharness", "alice@example.com",
		"cvkeharness/openrouter", "anthropic/claude-sonnet-4.6", "claude-sonnet-4-20250514",
		"meta-llama/Llama-3.3-70B-Instruct-Turbo", "https://openrouter.ai/api/v1",
		"http://localhost:1234/v1", "OpenRouterProductionAccountName",
		"/var/folders/y1/m5v9ft3n0r1_3cdtttc40cxh0000gn/T/TestOnboardingRefusesPastedKeyAndValidatesFileRef252490711/001/openai.key",
		"MyCompanyService2024/AliceProductionAccount", "ProductionDatabaseCredentials2024",
	}
	for _, s := range negatives {
		if looksLikeToken(s) {
			t.Errorf("%q flagged as a token", s)
		}
	}
}
