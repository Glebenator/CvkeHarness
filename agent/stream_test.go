package agent

import (
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

func collect(deltas ...string) (string, []string) {
	var chunks []string
	s := &textStream{emit: func(t string) { chunks = append(chunks, t) }}
	for _, d := range deltas {
		s.write(d)
	}
	s.flush()
	return strings.Join(chunks, ""), chunks
}

const testKeyBody = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdgcKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbcmw"

func TestStreamHoldsPrivateKeyBlockUntilEnd(t *testing.T) {
	key := "-----BEGIN RSA PRIVATE KEY-----\n"
	for i := 0; i+64 <= len(testKeyBody); i += 64 {
		key += testKeyBody[i:i+64] + "\n"
	}
	key += "-----END RSA PRIVATE KEY-----\n"
	var deltas []string
	deltas = append(deltas, "here is the key:\n")
	for _, line := range strings.SplitAfter(key, "\n") {
		deltas = append(deltas, line)
	}
	deltas = append(deltas, "done\n")
	text, chunks := collect(deltas...)
	if strings.Contains(text, testKeyBody[:64]) || strings.Contains(text, testKeyBody[64:128]) {
		t.Fatalf("key material streamed: %q", chunks)
	}
	if !strings.HasPrefix(text, "here is the key:\n") || !strings.HasSuffix(text, "done\n") {
		t.Fatalf("text: %q", text)
	}

	// An unclosed block is withheld, not leaked, at the end of the stream.
	text, _ = collect("before\n-----BEGIN OPENSSH PRIVATE KEY-----\n", testKeyBody[:70]+"\n", testKeyBody[70:140]+"\n")
	if strings.Contains(text, testKeyBody[:70]) || strings.Contains(text, testKeyBody[70:140]) || !strings.Contains(text, "withheld") || !strings.HasPrefix(text, "before\n") {
		t.Fatalf("unclosed block: %q", text)
	}

	// An endless block is withheld once it exceeds the bound, and text
	// after its END resumes.
	var big []string
	big = append(big, "-----BEGIN EC PRIVATE KEY-----\n")
	for range maxHeldBlock/64 + 8 {
		big = append(big, testKeyBody[:63]+"\n")
	}
	big = append(big, "-----END EC PRIVATE KEY-----\nafter\n")
	text, _ = collect(big...)
	if strings.Contains(text, testKeyBody[:63]) || !strings.Contains(text, "withheld") || !strings.HasSuffix(text, "after\n") {
		t.Fatalf("oversized block: %d bytes, suffix %q", len(text), text[max(0, len(text)-80):])
	}
}

func TestStreamLongLineKeepsSecretWhole(t *testing.T) {
	secret := strings.Repeat("Q", 40) + "-stream-holdback-literal-91c2"
	secrets.RegisterLiteral(secret)
	filler := strings.Repeat("x", maxPending+10)
	// The secret arrives split across deltas right after the line passed
	// maxPending without a space.
	text, chunks := collect(filler, secret[:20], secret[20:], " tail")
	if strings.Contains(text, secret[:20]) || strings.Contains(text, secret) || !strings.Contains(text, "REDACTED") {
		t.Fatalf("secret leaked across chunks: %d chunks", len(chunks))
	}
	for _, c := range chunks {
		if strings.Contains(c, secret[:12]) {
			t.Fatalf("chunk carries part of the secret: %q", c[max(0, len(c)-80):])
		}
	}
}

func TestStreamMasksSecretSplitByEscape(t *testing.T) {
	secret := "zq-escape-split-literal-77ab"
	secrets.RegisterLiteral(secret)
	text, _ := collect("value " + secret[:10] + "\x1b[0m" + secret[10:] + "\n")
	if strings.Contains(text, secret) || strings.ContainsRune(text, '\x1b') {
		t.Fatalf("text: %q", text)
	}
	if got := oneLine("a "+secret[:10]+"\x1b]0;t\x07"+secret[10:], 200); strings.Contains(got, secret) {
		t.Fatalf("oneLine: %q", got)
	}
}
