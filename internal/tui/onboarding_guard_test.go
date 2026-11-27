// Tests token heuristics and URL secret detection used by onboarding input guards.

package tui

import (
	"strings"
	"testing"
)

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

func TestFieldSecretLikeURL(t *testing.T) {
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	account := fakeToken("0123456789abcdef", 32)
	gateway := "https://gateway.ai.cloudflare.com/v1/" + account + "/my-gateway/openai"
	if !looksLikeToken(gateway) {
		t.Fatal("fixture no longer looks like a token; the test would not exercise the path rule")
	}
	if fieldSecretLike(gateway, fieldURL) {
		t.Errorf("gateway URL refused: %q", gateway)
	}
	for i := 1; i <= len(gateway); i++ {
		if fieldSecretLike(gateway[:i], fieldURL) {
			t.Fatalf("prefix refused: %q", gateway[:i])
		}
	}
	for name, s := range map[string]string{
		"query":      "https://gateway.example.com/v1?key=" + fakeToken(alnum, 32),
		"userinfo":   "https://user:" + fakeToken(alnum, 24) + "@gateway.example.com/v1",
		"bare key":   "gsk_" + fakeToken(alnum, 52),
		"fragment":   "https://gateway.example.com/v1#" + fakeToken(alnum, 32),
		"known key":  "https://gateway.example.com/v1/ghp_" + fakeToken(alnum, 36),
		"semicolon":  "https://gateway.example.com/v1?x=1;key=gsk_" + fakeToken(alnum, 52),
		"malformed":  "https://gateway.example.com/v1?x=%zz&k=" + fakeToken(alnum, 32),
		"host":       "https://gsk_" + fakeToken(alnum, 52),
		"host label": "https://" + fakeToken(alnum, 40) + ".example.com/v1",
		"path":       "https://gateway.example.com/v1/" + fakeToken(alnum, 40) + "/openai",
	} {
		if !fieldSecretLike(s, fieldURL) {
			t.Errorf("%s: %q not refused", name, s)
		}
	}
	if !fieldSecretLike(account, fieldModel) {
		t.Error("a hex token in a non-URL field is no longer refused")
	}
}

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
