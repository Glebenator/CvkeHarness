// Tests token heuristics and URL secret detection used by the shared input guards.

package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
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

func TestFileFieldAcceptsKeyLookingPaths(t *testing.T) {
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	paths := []string{
		`C:\Users\alex2\AppData\Roaming\cvke\openai.key`,
		`D:\secrets\OpenAI\key1.txt`,
		`\\fileserver\keys\OpenAI\Key2024a.txt`,
		"/Users/alex/keys/sk-proj-key-for-openai-prod.txt",
		"~/keys/sk-proj-key-for-openai-prod.txt",
		"file:///Users/alex/keys/sk-proj-key-for-openai-prod.txt",
		"/var/folders/y1/m5v9ft3n0r1_3cdtttc40cxh0000gn/T/TestKeyFile2846153/001/openai.key",
		"/private/var/folders/qz/xk3b2v7n4m1p8r6t5w9y0c2d0000gn/T/go-build3141592/b001/Key7Ab3",
	}
	for _, path := range paths {
		if fieldSecretLike(path, fieldFile) {
			t.Errorf("File field refuses %q", path)
		}
		var cursor fieldCursor
		typed := ""
		for _, r := range path {
			if _, refused := cursor.edit(&typed, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}}, 1024, fieldFile); refused != refusedNone {
				t.Errorf("typing %q was refused at %q", path, typed)
				break
			}
		}
		pasted := ""
		if _, refused := cursor.edit(&pasted, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(path), Paste: true}, 1024, fieldFile); refused != refusedNone || pasted != path {
			t.Errorf("pasting %q gave %q (refusal %v)", path, pasted, refused)
		}
	}
	bare := "sk-proj-" + fakeToken(alnum, 48)
	for _, kind := range []inputField{fieldFile, fieldModel, fieldEnv, fieldURL} {
		if !fieldSecretLike(bare, kind) {
			t.Errorf("a bare key is no longer refused in field %v", kind)
		}
	}
	if !fieldSecretLike("https://gateway.example.com/v1/"+bare, fieldURL) {
		t.Error("a key inside a base URL is no longer refused")
	}
}
