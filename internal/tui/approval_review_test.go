package tui_test

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/tui"
)

// openCard opens req in a w×h shell and returns the shell and a pointer to
// the decision it resolves with (nil until resolved).
func openCard(t *testing.T, clk *fakeClock, req approval.Request, w, h int) (*tui.Shell, *approval.Decision) {
	t.Helper()
	th := plainTheme()
	s := tui.New(tui.Options{Status: defaultStatus(), Theme: &th, Now: clk.Now, Width: w, Height: h})
	got := new(approval.Decision)
	got.Outcome = ""
	s.Update(tui.OpenApprovalMsg{Pending: tui.PendingApproval{ID: req.ID, Source: "queue", Request: req, Resolve: func(d approval.Decision, _ error) { *got = d }}})
	if !s.HasModal() {
		t.Fatal("approval modal did not open")
	}
	return s, got
}

var dividerRe = regexp.MustCompile(`lines (\d+)-(\d+)/(\d+)`)

// visibleBodyLines parses the divider's "lines a-b/n" (or, with no divider
// count, reports the whole body as visible).
func visibleBodyLines(frame string) (from, to, total int, ok bool) {
	m := dividerRe.FindStringSubmatch(frame)
	if m == nil {
		return 0, 0, 0, false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	n, _ := strconv.Atoi(m[3])
	return a, b, n, true
}

func heavyTaintTier2(clk *fakeClock) approval.Request {
	req := sampleTier2Req(clk.Now())
	req.Card.Taint = nil
	for i := range 8 {
		label := fmt.Sprintf("log_inspect:/var/log/app/source-%d-%s.log", i, strings.Repeat("x", 140))
		req.Card.Taint = append(req.Card.Taint, approval.TaintSource{Label: label[:140]})
	}
	return req
}

// TestApprovalModalHeavyTaintStaysReviewable is the reviewer's C1 probe:
// eight 140-character taint sources at 80×24 used to fill the fixed header,
// leaving no body and an approvable prompt.
func TestApprovalModalHeavyTaintStaysReviewable(t *testing.T) {
	clk := newFakeClock()
	req := heavyTaintTier2(clk)
	s, got := openCard(t, clk, req, 80, 24)
	frame := s.View()
	assertFrameBounds(t, frame, 80, 24)
	for _, want := range []string{"Target: prod-db-01", "Reversibility: Irreversible", "Why Tier 2:", "(+7 more)]", "Type to confirm: postgres-primary", "Scroll to the end to enable confirmation"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("frame lacks %q:\n%s", want, frame)
		}
	}
	if strings.Count(frame, "source-") > 2 {
		t.Fatalf("taint provenance is not bounded in the header:\n%s", frame)
	}
	from, to, total, ok := visibleBodyLines(frame)
	if !ok || to-from+1 < 5 {
		t.Fatalf("want at least 5 visible body lines, got %d-%d/%d:\n%s", from, to, total, frame)
	}

	clk.Advance(tui.DefaultInputGuard)
	sendRunes(s, approval.SalientTarget(req.Card))
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got.Outcome != "" {
		t.Fatalf("approved before the card was scrolled to the end: %+v", got)
	}
	// End jumps past unseen lines: still not approvable.
	s.Update(tea.KeyMsg{Type: tea.KeyEnd})
	if f := s.View(); !strings.Contains(f, "not shown yet") {
		t.Fatalf("End over unseen lines should still block confirmation:\n%s", f)
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got.Outcome != "" {
		t.Fatalf("approved with unseen lines: %+v", got)
	}

	// Scroll line by line from the top: every card line is reachable.
	scrollAll := func() string {
		s.Update(tea.KeyMsg{Type: tea.KeyHome})
		seen := map[string]bool{}
		for range total + 2 {
			for _, l := range strings.Split(s.View(), "\n") {
				seen[strings.TrimSpace(strings.Trim(l, "║│ "))] = true
			}
			s.Update(tea.KeyMsg{Type: tea.KeyDown})
		}
		return strings.Join(mapKeys(seen), "\n")
	}
	all := scrollAll()
	// n9: the taint list shows three sources, then "+N more".
	wants := []string{"Targets (2, highest risk first):", "Command:", "docker compose -f /srv/db/compose.yml", "Changes:", "recreate postgres-primary", "Binds: deadbeef0123", "Tainted by (8):",
		"+5 more (press Ctrl+T to expand)"}
	for i := range 3 {
		wants = append(wants, fmt.Sprintf("source-%d-", i))
	}
	for _, w := range wants {
		if !strings.Contains(all, w) {
			t.Errorf("never shown while scrolling: %q", w)
		}
	}
	if strings.Contains(all, "source-3-") {
		t.Error("collapsed taint list showed a fourth source")
	}
	// Ctrl+T lists every source.
	s.Update(tea.KeyMsg{Type: tea.KeyCtrlT})
	_, _, total, _ = visibleBodyLines(s.View())
	all = scrollAll()
	for i := range 8 {
		if w := fmt.Sprintf("source-%d-", i); !strings.Contains(all, w) {
			t.Errorf("expanded list never showed %q", w)
		}
	}
	if f := s.View(); strings.Contains(f, "to enable confirmation") {
		t.Fatalf("confirmation still disabled after scrolling the whole body:\n%s", f)
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got.Outcome != approval.Approved {
		t.Fatalf("Outcome = %q after reviewing the whole card, want approved", got.Outcome)
	}
}

func mapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestApprovalModalLowerRankedDestructiveTargetIsListed is the reviewer's
// probe of a benign network read ranked above an rm -rf: the prompt must
// say there is another target and the body must list it.
func TestApprovalModalLowerRankedDestructiveTargetIsListed(t *testing.T) {
	clk := newFakeClock()
	req := approval.Request{
		ID: "req-two-targets",
		Card: approval.EffectCard{
			Action:        "shell",
			Summary:       "Fetch docs and clean data",
			Command:       "curl -s https://docs.python.org/3/ >/dev/null && rm -rf /srv/data",
			Target:        approval.Target{Host: "web-01", Environment: "staging"},
			Reversibility: approval.Irreversible,
			Tier:          approval.Tier2,
			Changes: []approval.Change{
				{Kind: approval.ChangeRemote, Subject: "docs.python.org", Action: "fetch"},
				{Kind: approval.ChangeFile, Subject: "/srv/data", Action: "delete"},
			},
		},
	}
	targets := approval.Targets(req.Card)
	if len(targets) != 2 || targets[0] != "docs.python.org" || approval.SalientTarget(req.Card) != "docs.python.org" {
		t.Fatalf("fixture: targets=%v salient=%q", targets, approval.SalientTarget(req.Card))
	}
	s, _ := openCard(t, clk, req, 80, 24)
	frame := s.View()
	for _, want := range []string{
		"Type to confirm: docs.python.org (+1 other target — scroll to review)",
		"Targets (2, highest risk first):",
		"1. docs.python.org (re-type)",
		"2. /srv/data",
		"Action: shell — Fetch docs and clean data",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("frame lacks %q:\n%s", want, frame)
		}
	}
	if strings.Index(frame, "1. docs.python.org") > strings.Index(frame, "2. /srv/data") {
		t.Fatalf("targets not listed highest risk first:\n%s", frame)
	}
}

// TestApprovalModalTooSmallRefusesApproval covers terminal heights 6–12: the
// card cannot be reviewed, so it shows the enlarge banner, ignores every
// approval key and still rejects.
func TestApprovalModalTooSmallRefusesApproval(t *testing.T) {
	clk := newFakeClock()
	cards := map[string]approval.Request{"tier1": sampleTier1Req(clk.Now()), "tier2": sampleTier2Req(clk.Now())}
	for name, req := range cards {
		for h := 6; h <= 12; h++ {
			t.Run(fmt.Sprintf("%s_80x%d", name, h), func(t *testing.T) {
				s, got := openCard(t, clk, req, 80, h)
				frame := s.View()
				assertFrameBounds(t, frame, 80, h)
				if !strings.Contains(frame, "Terminal too small to review this action") {
					t.Fatalf("no too-small banner at height %d:\n%s", h, frame)
				}
				clk.Advance(tui.DefaultInputGuard)
				s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
				if req.Card.Tier == approval.Tier2 {
					sendRunes(s, approval.SalientTarget(req.Card))
				}
				for range 40 {
					s.Update(tea.KeyMsg{Type: tea.KeyPgDown})
					_ = s.View()
				}
				s.Update(tea.KeyMsg{Type: tea.KeyEnter})
				s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
				if got.Outcome != "" || !s.HasModal() {
					t.Fatalf("too-small modal resolved on approval input: %+v", got)
				}
				s.Update(tea.KeyMsg{Type: tea.KeyCtrlR})
				if got.Outcome != approval.Rejected || s.HasModal() {
					t.Fatalf("Ctrl+R in too-small modal: outcome %q, modal open %v", got.Outcome, s.HasModal())
				}
			})
		}
	}
}

// TestApprovalModalTooSmallNamesWorkingSize checks the banner's "need at
// least W×H" is the real threshold, and that enlarging re-arms the guard.
func TestApprovalModalTooSmallNamesWorkingSize(t *testing.T) {
	clk := newFakeClock()
	req := sampleTier2Req(clk.Now())
	s, _ := openCard(t, clk, req, 80, 10)
	frame := s.View()
	m := regexp.MustCompile(`need at least (\d+)×(\d+)`).FindStringSubmatch(frame)
	if m == nil {
		t.Fatalf("banner does not name a size:\n%s", frame)
	}
	w, _ := strconv.Atoi(m[1])
	h, _ := strconv.Atoi(m[2])
	if w != 80 {
		t.Fatalf("need width %d, want 80", w)
	}
	s.Update(tea.WindowSizeMsg{Width: 80, Height: h - 1})
	if f := s.View(); !strings.Contains(f, "Terminal too small") {
		t.Fatalf("80×%d should still be too small:\n%s", h-1, f)
	}
	s.Update(tea.WindowSizeMsg{Width: 80, Height: h})
	f := s.View()
	assertFrameBounds(t, f, 80, h)
	if strings.Contains(f, "Terminal too small") || !strings.Contains(f, "Type to confirm: postgres-primary") {
		t.Fatalf("80×%d should be reviewable:\n%s", h, f)
	}
	if from, to, _, ok := visibleBodyLines(f); !ok || to-from+1 < 5 {
		t.Fatalf("80×%d shows %d-%d body lines, want 5:\n%s", h, from, to, f)
	}
	// Narrow terminals name the minimum width.
	s.Update(tea.WindowSizeMsg{Width: 30, Height: 40})
	if f := s.View(); !strings.Contains(f, "40×") {
		t.Fatalf("30 columns should ask for 40:\n%s", f)
	}
}

// TestTier2ModalRejectsPastedConfirmation is Q6: a bracketed paste of the
// exact target must not fill the re-type field, and the action and target
// stay visible next to the confirmation.
func TestTier2ModalRejectsPastedConfirmation(t *testing.T) {
	clk := newFakeClock()
	req := sampleTier2Req(clk.Now())
	req.Card.Taint = nil
	req.Card.Target = approval.Target{Host: "db-01", Environment: "staging"}
	s, got := openCard(t, clk, req, 100, 30)
	_ = s.View()
	clk.Advance(tui.DefaultInputGuard)
	reviewWholeCard(t, s)
	salient := approval.SalientTarget(req.Card)
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(salient), Paste: true})
	frame := s.View()
	if strings.Contains(frame, "> "+salient) || !strings.Contains(frame, "Pasting is disabled here — type the name.") {
		t.Fatalf("pasted confirmation was accepted or refused silently:\n%s", frame)
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got.Outcome != "" {
		t.Fatalf("paste + Enter resolved the card: %+v", got)
	}
	lines := strings.Split(frame, "\n")
	for i, l := range lines {
		if strings.Contains(l, "Type to confirm: "+salient) {
			if i == 0 || !strings.Contains(lines[i-1], "Action: compose_manage") {
				t.Fatalf("action not shown beside the confirmation:\n%s", frame)
			}
		}
	}
	sendRunes(s, salient)
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got.Outcome != approval.Approved {
		t.Fatalf("typed confirmation: outcome %q, want approved", got.Outcome)
	}
}

// TestApprovalModalNarrowFooterKeepsCancel is m3: the Esc hint survives a
// narrow footer and the in-card key help wraps instead of clipping.
func TestApprovalModalNarrowFooterKeepsCancel(t *testing.T) {
	clk := newFakeClock()
	req := sampleTier2Req(clk.Now())
	req.Card.Taint = nil
	s, _ := openCard(t, clk, req, 60, 40)
	frame := s.View()
	assertFrameBounds(t, frame, 60, 40)
	lines := strings.Split(frame, "\n")
	if footer := lines[len(lines)-1]; !strings.Contains(footer, "Esc cancel turn") {
		t.Fatalf("footer lacks unclipped %q: %q", "Esc cancel turn", footer)
	}
	if strings.Contains(frame, "c…") {
		t.Fatalf("a hint was clipped mid-word:\n%s", frame)
	}
}

// TestApprovalModalNeverClipsItsPromptWhileReviewing: the help line changes
// as the card is reviewed (and wraps differently by width); the modal must
// keep its prompt and bottom border on screen in every state.
func TestApprovalModalNeverClipsItsPromptWhileReviewing(t *testing.T) {
	clk := newFakeClock()
	for w := 44; w <= 100; w += 4 {
		for _, h := range []int{22, 26, 30} {
			s, _ := openCard(t, clk, heavyTaintTier2(clk), w, h)
			_ = s.View()
			clk.Advance(tui.DefaultInputGuard)
			for _, k := range []tea.KeyType{tea.KeyEnd, tea.KeyHome, tea.KeyPgDown, tea.KeyPgDown, tea.KeyEnd} {
				s.Update(tea.KeyMsg{Type: k})
				frame := s.View()
				if strings.Contains(frame, "Terminal too small") {
					continue
				}
				if !strings.Contains(frame, "╚") || !strings.Contains(frame, "> _") {
					t.Fatalf("%dx%d after %v: prompt or border clipped:\n%s", w, h, k, frame)
				}
			}
		}
	}
}
