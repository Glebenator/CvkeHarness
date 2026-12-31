// Tests Effect Card scrolling, full-review checks, small-terminal guards, and paste blocking.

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

func TestApprovalModalHeavyTaintStaysReviewable(t *testing.T) {
	clk := newFakeClock()
	req := heavyTaintTier2(clk)
	s, got := openCard(t, clk, req, 80, 24)
	frame := s.View()
	assertFrameBounds(t, frame, 80, 24)
	for _, want := range []string{"Target", "prod-db-01", "Reversibility", "Irreversible", "Why high-risk", "(+7 more)]", "Type to confirm: postgres-primary", "Read to the end to confirm"} {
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
	s.Update(tea.KeyMsg{Type: tea.KeyEnd})
	if f := s.View(); !strings.Contains(f, "not shown yet") {
		t.Fatalf("End over unseen lines should still block confirmation:\n%s", f)
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got.Outcome != "" {
		t.Fatalf("approved with unseen lines: %+v", got)
	}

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
	wants := []string{"Targets (2, highest risk first)", "Command", "docker compose -f /srv/db/compose.yml", "Changes", "recreate container postgres-primary", "binds deadbeef0123", "Tainted by (8)",
		"+5 more · Ctrl+T to expand"}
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
	s.Update(tea.KeyMsg{Type: tea.KeyCtrlT})
	_, _, total, _ = visibleBodyLines(s.View())
	all = scrollAll()
	for i := range 8 {
		if w := fmt.Sprintf("source-%d-", i); !strings.Contains(all, w) {
			t.Errorf("expanded list never showed %q", w)
		}
	}
	if f := s.View(); strings.Contains(f, "Read to the end to confirm") || strings.Contains(f, "not shown yet") {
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
		"Type to confirm: docs.python.org (+1 other target, scroll to review)",
		"Targets (2, highest risk first)",
		"1. docs.python.org (re-type)",
		"2. /srv/data",
		"shell · Fetch docs and clean data",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("frame lacks %q:\n%s", want, frame)
		}
	}
	if strings.Index(frame, "1. docs.python.org") > strings.Index(frame, "2. /srv/data") {
		t.Fatalf("targets not listed highest risk first:\n%s", frame)
	}
}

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

func TestApprovalModalTooSmallNamesWorkingSize(t *testing.T) {
	clk := newFakeClock()
	req := sampleTier2Req(clk.Now())
	s, _ := openCard(t, clk, req, 80, 10)
	frame := s.View()
	m := regexp.MustCompile(`at least (\d+)×(\d+)`).FindStringSubmatch(frame)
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
	s.Update(tea.WindowSizeMsg{Width: 30, Height: 40})
	if f := s.View(); !strings.Contains(f, "40×") {
		t.Fatalf("30 columns should ask for 40:\n%s", f)
	}
}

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
	if strings.Contains(frame, "› "+salient) || !strings.Contains(frame, "Pasting is off here. Type the name.") {
		t.Fatalf("pasted confirmation was accepted or refused silently:\n%s", frame)
	}
	s.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got.Outcome != "" {
		t.Fatalf("paste + Enter resolved the card: %+v", got)
	}
	lines := strings.Split(frame, "\n")
	for i, l := range lines {
		if strings.Contains(l, "Type to confirm: "+salient) {
			if i == 0 || !strings.Contains(lines[i-1], "compose_manage") {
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

func TestApprovalModalNarrowFooterKeepsCancel(t *testing.T) {
	clk := newFakeClock()
	req := sampleTier2Req(clk.Now())
	req.Card.Taint = nil
	s, _ := openCard(t, clk, req, 60, 40)
	frame := s.View()
	assertFrameBounds(t, frame, 60, 40)
	lines := strings.Split(frame, "\n")
	if footer := lines[len(lines)-1]; !strings.Contains(footer, "Esc Cancel turn") {
		t.Fatalf("footer lacks unclipped %q: %q", "Esc Cancel turn", footer)
	}
	if strings.Contains(frame, "c…") {
		t.Fatalf("a hint was clipped mid-word:\n%s", frame)
	}
}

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
				if !strings.Contains(frame, "╚") || !strings.Contains(frame, "› _") {
					t.Fatalf("%dx%d after %v: prompt or border clipped:\n%s", w, h, k, frame)
				}
			}
		}
	}
}

func TestApprovalModalCleanLocalHeaderAndNoDuplicateAction(t *testing.T) {
	clk := newFakeClock()
	req := approval.Request{
		ID: "req-local-read",
		Card: approval.EffectCard{
			Action:            "shell",
			Summary:           "UNCONFINED read via /bin/sh",
			Command:           "docker --version; docker ps -a",
			Target:            approval.Target{Host: "dev-laptop.local"},
			Reversibility:     approval.Reversible,
			ReversibilityNote: "Read-only — runs unconfined",
			Tier:              approval.Tier1,
		},
		Reason: `Unknown commands: ask (llm_advisor profile) — "runs unconfined (not a sandboxed read)"`,
	}
	s, _ := openCard(t, clk, req, 100, 30)
	frame := s.View()
	if strings.Contains(frame, "unknown env") || strings.Contains(frame, "(unverified)") {
		t.Fatalf("local host header should omit unknown env/unverified noise:\n%s", frame)
	}
	if !strings.Contains(frame, "Target") || !strings.Contains(frame, "dev-laptop.local") {
		t.Fatalf("missing clean host target:\n%s", frame)
	}
	if count := strings.Count(frame, "shell · UNCONFINED read via /bin/sh"); count != 1 {
		t.Fatalf("Action line appeared %d times, want 1:\n%s", count, frame)
	}

	singleTier2 := approval.Request{
		ID: "req-single-t2",
		Card: approval.EffectCard{
			Action:        "shell",
			Summary:       "UNCONFINED shell execution via /bin/sh",
			Command:       "rm notes.txt",
			Target:        approval.Target{Host: "dev-laptop.local"},
			Reversibility: approval.ReversibilityUnknown,
			Changes:       []approval.Change{{Kind: approval.ChangeFile, Subject: "./notes.txt", Action: "delete"}},
			Tier:          approval.Tier2,
		},
	}
	s2, _ := openCard(t, clk, singleTier2, 100, 30)
	frame2 := s2.View()
	if strings.Count(frame2, "shell · UNCONFINED shell execution via /bin/sh") != 1 {
		t.Fatalf("Tier 2 Action line duplicated:\n%s", frame2)
	}
	if strings.Contains(frame2, "1. ./notes.txt (re-type)") {
		t.Fatalf("single-target Tier 2 card should not repeat Target block already shown in prompt:\n%s", frame2)
	}
	if !strings.Contains(frame2, "Type to confirm: ./notes.txt") {
		t.Fatalf("missing confirmation target:\n%s", frame2)
	}
}
