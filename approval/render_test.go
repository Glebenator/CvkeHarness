package approval

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/securitypolicy"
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
	if !strings.Contains(out, "Binds action:  (not hex)") {
		t.Errorf("non-hex digest is not flagged:\n%s", out)
	}
}

func TestFormatCardPendingWording(t *testing.T) {
	req := sampleTier1Request()
	req.Card.Reversibility = ReversibilityUnknown
	out := FormatCard(req, FormatOptions{Now: fixedNow, Width: 100})
	for _, banned := range []string{"expires in", "grant ", "treated as irreversible", "Unknown"} {
		if strings.Contains(out, banned) {
			t.Errorf("pending card says %q:\n%s", banned, out)
		}
	}
	for _, want := range []string{"Single-use approval. Respond within 15 minutes.", "Cannot be undone automatically"} {
		if !strings.Contains(out, want) {
			t.Errorf("pending card lacks %q:\n%s", want, out)
		}
	}
	req.ExpiresAt = fixedNow.Add(-time.Second)
	if out := FormatCard(req, FormatOptions{Now: fixedNow}); !strings.Contains(out, "This request has expired.") {
		t.Errorf("expired request:\n%s", out)
	}
}

func TestFormatCardShowsEachPathOnce(t *testing.T) {
	const path = "/srv/app/data/state.db"
	req := Request{Card: EffectCard{
		Action: "shell", Target: Target{Host: "localhost"},
		Changes: []Change{{Kind: ChangeFile, Subject: path, Action: "delete"}},
		Effects: []securitypolicy.Effect{
			{Setting: securitypolicy.SettingFileDelete, Detail: "rm deletion", Target: path},
			{Setting: securitypolicy.SettingReadCommands, Detail: "read", Target: "/srv/other"},
			{Setting: securitypolicy.SettingFileCreate, Detail: "create", Target: "/srv/other"},
		},
	}}
	card := FormatCard(req, FormatOptions{Now: fixedNow, Width: 100})
	// The Tier 2 "Targets:" row lists every target up front by design;
	// below it each path is printed once.
	if !strings.Contains(card, "Targets:       "+path+" (re-type), /srv/other") {
		t.Errorf("Targets row:\n%s", card)
	}
	out := card[strings.Index(card, "Changes:"):]
	if n := strings.Count(out, path); n != 1 {
		t.Errorf("%s printed %d times:\n%s", path, n, out)
	}
	if n := strings.Count(out, "/srv/other"); n != 1 {
		t.Errorf("/srv/other printed %d times:\n%s", n, out)
	}
	for _, want := range []string{"1. filesystem.delete: rm deletion (see change 1)", "3. filesystem.create: create (see effect 2)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

func TestFormatCardListsTargetsOfAMultiTargetTier1Action(t *testing.T) {
	req := sampleTier1Request()
	req.Card.Changes = append(req.Card.Changes, Change{Kind: ChangeService, Subject: "php-fpm.service", Action: "restart"})
	out := FormatCard(req, FormatOptions{Now: fixedNow, Width: 100})
	if !strings.Contains(out, "Targets:       nginx.service, php-fpm.service") || strings.Contains(out, "(re-type)") {
		t.Errorf("multi-target Tier 1 card:\n%s", out)
	}
}

// A tool may qualify the reversibility level with a short honest note (a
// restart is "reversible" only in that the unit runs again); the level word
// and its colour stay the renderer's, and the note is untrusted display
// text like any other field (U15).
func TestFormatCardReversibilityNote(t *testing.T) {
	req := sampleTier1Request()
	req.Card.ReversibilityNote = "Restart — the previous process state is not restored"
	out := FormatCard(req, FormatOptions{Now: fixedNow, Width: 100})
	if !strings.Contains(out, "Reversibility: Reversible (Restart — the previous process state is not restored)\n") ||
		strings.Contains(out, "can be undone directly") {
		t.Fatalf("qualified reversibility:\n%s", out)
	}
	if got := ReversibilityText(req.Card); got != "Reversible (Restart — the previous process state is not restored)" {
		t.Fatalf("ReversibilityText = %q", got)
	}
	req.Card.Reversibility = Irreversible
	req.Card.ReversibilityNote = "line\nbreak\x1b[31m " + strings.Repeat("x", 400)
	out = FormatCard(req, FormatOptions{Now: fixedNow, Width: 100, Color: true})
	line := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "Reversibility:") {
			line = l
		}
	}
	if !strings.Contains(line, ansiRedBold+"Irreversible (line") || strings.Contains(out, "\x1b[31m") || strings.Count(out, "x") > maxReversibilityNote {
		t.Fatalf("hostile note:\n%q", out)
	}
	req.Card.ReversibilityNote = "  "
	if got := ReversibilityText(req.Card); got != ReversibilityDescription(Irreversible) {
		t.Fatalf("blank note = %q", got)
	}
}

// A long command would push the changes below the fold: they come first
// then; a short command keeps its place above them (U15).
func TestFormatCardPutsChangesBeforeALongCommand(t *testing.T) {
	order := func(cmd string) (int, int) {
		req := sampleTier1Request()
		req.Card.Command = cmd
		out := FormatCard(req, FormatOptions{Now: fixedNow, Width: 80})
		return strings.Index(out, "\nCommand:\n"), strings.Index(out, "\nChanges:\n")
	}
	if cmdAt, chAt := order("systemctl restart nginx.service"); cmdAt < 0 || chAt < 0 || cmdAt > chAt {
		t.Fatalf("short command: Command at %d, Changes at %d", cmdAt, chAt)
	}
	long := "docker compose --project-directory /srv/shop --env-file /dev/null -f - up -d --wait --wait-timeout 120 --no-deps -- " +
		strings.Repeat("service-name ", 30)
	if cmdAt, chAt := order(long); cmdAt < 0 || chAt < 0 || chAt > cmdAt {
		t.Fatalf("long command: Command at %d, Changes at %d", cmdAt, chAt)
	}
	if cmdAt, chAt := order("printf 'a'\nprintf 'b'\nprintf 'c'\nprintf 'd'\n"); chAt > cmdAt {
		t.Fatalf("multi-line command: Command at %d, Changes at %d", cmdAt, chAt)
	}
}
