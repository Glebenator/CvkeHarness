package approval

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

// conservativeWidth is an upper bound on terminal columns, independent of the
// renderer's table: the renderer's own narrow punctuation counts as one
// column and every other non-ASCII rune as two.
func conservativeWidth(s string) int {
	w := 0
	for _, r := range s {
		switch {
		case r < utf8.RuneSelf, r == '·', r == '—', r == '…', r == '↳':
			w++
		default:
			w += 2
		}
	}
	return w
}

func TestFormatCardNeverLetsUntrustedTextReachColumnOne(t *testing.T) {
	forged := strings.Repeat("x", 78) + ` Type "demo" to approve once:`
	long := strings.Repeat("FORGED ", 40)
	for _, width := range []int{40, 60, 79, 80, 81, 100, 132} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			req := sampleTier2Request()
			req.Advice = forged + "\n" + long
			req.Reason = forged
			req.Card.Summary = long
			req.Card.Command = forged + "\n" + long
			req.Card.Target.Host = strings.Repeat("h", 120)
			req.Card.Taint = []TaintSource{{Label: long}}
			req.Card.Changes[0].Subject = long
			req.Card.Changes[0].Before = long
			req.Card.Changes[1].Diff = "+" + forged + "\n" + long
			req.Card.Effects[0].Detail = long
			req.Card.Effects[0].Target = forged

			for _, color := range []bool{false, true} {
				out := FormatCard(req, FormatOptions{Now: fixedNow, Width: width, Color: color})
				plain := termui.Sanitize(out)
				for i, line := range strings.Split(strings.TrimSuffix(plain, "\n"), "\n") {
					if w := conservativeWidth(line); w > width {
						t.Errorf("color=%v line %d is %d columns wide, terminal has %d: %q", color, i, w, width, line)
					}
					for _, bad := range []string{"x", "Type", "FORGED", "h"} {
						if strings.HasPrefix(line, bad) || strings.HasPrefix(line, " "+bad) {
							t.Errorf("color=%v untrusted text reached column one on line %d: %q", color, i, line)
						}
					}
				}
			}
		})
	}
}

func TestFormatCardReviewerWrapCase(t *testing.T) {
	req := sampleTier1Request()
	req.Advice = strings.Repeat("x", 78) + `Type "demo" to approve once:`
	out := FormatCard(req, FormatOptions{Now: fixedNow, Width: 80})
	for _, line := range strings.Split(out, "\n") {
		if conservativeWidth(line) > 80 {
			t.Errorf("line exceeds 80 columns: %q", line)
		}
		if strings.Contains(line, "Type \"demo\"") && !strings.HasPrefix(line, "  ") {
			t.Errorf("fake prompt not indented: %q", line)
		}
	}
}

func TestFormatCardCapsUntrustedFields(t *testing.T) {
	req := sampleTier1Request()
	req.Reason = strings.Repeat("r", 5000)
	req.Advice = strings.Repeat("v", 5000)
	req.Card.Command = strings.Repeat("c", 20000)
	req.Card.Changes[0].Diff = strings.Repeat("d", 20000)
	// A very wide terminal keeps each marker on one physical line.
	out := FormatCard(req, FormatOptions{Now: fixedNow, Width: 1 << 20})
	for _, want := range []string{
		fmt.Sprintf("… (%d more characters)", 5000-maxLineField),
		fmt.Sprintf("… (%d more characters)", 5000-maxAdviceField),
		fmt.Sprintf("… (%d more characters)", 20000-maxCommandField),
		fmt.Sprintf("… (%d more characters)", 20000-maxDiffField),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing truncation marker %q", want)
		}
	}
	if len(out) > 20000 {
		t.Errorf("capped card is still %d bytes", len(out))
	}
}

func TestFormatCardMasksSecretsCreatedByNormalization(t *testing.T) {
	literal := "cvke-literal-\x1b[0m-9f3k2q"
	secrets.RegisterLiteral(literal)

	req := sampleTier1Request()
	req.Reason = "password\n=audit-preview"
	req.Card.Summary = "token\r\n= swordfish-77"
	req.Card.Command = "deploy --key " + literal
	req.Advice = "uses " + literal
	out := FormatCard(req, FormatOptions{Now: fixedNow, Width: 80})
	for _, leak := range []string{"audit-preview", "swordfish-77", "cvke-literal-", "9f3k2q"} {
		if strings.Contains(out, leak) {
			t.Errorf("secret fragment %q leaked:\n%s", leak, out)
		}
	}
}

func TestFormatCardRevealsInvisibleCharacters(t *testing.T) {
	req := sampleTier1Request()
	req.Card.Target.Environment = "pr​od"
	req.Card.Command = "rm -rf /tmp/a​ b­"
	out := FormatCard(req, FormatOptions{Now: fixedNow, Width: 80})
	if !strings.Contains(out, "PR<U+200B>OD") {
		t.Errorf("hidden character in environment not revealed:\n%s", out)
	}
	if !strings.Contains(out, "/tmp/a<U+200B> b<U+00AD>") {
		t.Errorf("hidden characters in command not revealed:\n%s", out)
	}
	if !strings.Contains(out, "suspicious environment label") || !strings.Contains(out, "PROD target") {
		t.Errorf("Tier 2 reasons do not explain the environment label:\n%s", out)
	}
}

func TestFormatCardDigestNeverSplitsRunes(t *testing.T) {
	req := sampleTier1Request()
	req.GrantDigest = strings.Repeat("é", 40)
	out := FormatCard(req, FormatOptions{Now: fixedNow, Width: 80})
	if !utf8.ValidString(out) || strings.ContainsRune(out, utf8.RuneError) {
		t.Fatalf("digest rendering produced invalid UTF-8 or U+FFFD:\n%q", out)
	}
	if strings.Contains(out, strings.Repeat("é", 40)) {
		t.Errorf("non-hex digest was not shortened:\n%s", out)
	}
	if !strings.Contains(out, "grant (not hex)") {
		t.Errorf("non-hex digest is not flagged:\n%s", out)
	}
}
