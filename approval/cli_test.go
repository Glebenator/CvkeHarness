package approval

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

var fixedNow = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

func sampleTier1Request() Request {
	return Request{
		ID:          "req-1",
		Reason:      "policy requires approval for system.service_changes",
		GrantDigest: "abcd1234ef567890",
		Advice:      "Safe routine restart to pick up the updated upstream pool.",
		ExpiresAt:   fixedNow.Add(15 * time.Minute),
		Card: EffectCard{
			Action:        "service_manage",
			Summary:       "Restart nginx after config reload",
			Command:       "systemctl restart nginx.service",
			Target:        Target{Host: "staging-web-01", Environment: "staging", Verified: true},
			Changes:       []Change{{Kind: ChangeService, Subject: "nginx.service", Action: "restart", Before: "active (running)", After: "restarted"}},
			Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingServiceChanges, Detail: "restart unit", Target: "nginx.service"}},
			Reversibility: Reversible,
			Tier:          Tier1,
		},
	}
}

func sampleTier2Request() Request {
	return Request{
		ID:          "req-2",
		Reason:      "policy requires approval for remote.container_changes",
		GrantDigest: "deadbeef00010002000300040005000600070008",
		ExpiresAt:   fixedNow.Add(15 * time.Minute),
		Card: EffectCard{
			Action:  "compose_manage",
			Summary: "Upgrade postgres container image",
			Command: "docker compose up -d postgres",
			Target:  Target{Host: "prod-db-01", Environment: "prod", Verified: true},
			Taint:   []TaintSource{{Label: "web_fetch:example.com", At: fixedNow}},
			Changes: []Change{
				{
					Kind:     ChangeContainer,
					Subject:  "postgres",
					Action:   "upgrade",
					Before:   "postgres:16.1@sha256:aaa",
					After:    "postgres:16.2@sha256:bbb",
					Stateful: true,
				},
				{
					Kind:    ChangeFile,
					Subject: "/srv/db/compose.yaml",
					Action:  "modify",
					Diff:    "-image: postgres:16.1@sha256:aaa\n+image: postgres:16.2@sha256:bbb",
				},
			},
			Effects: []securitypolicy.Effect{
				{Setting: securitypolicy.SettingContainerChanges, Detail: "upgrade stateful container", Target: "postgres"},
				{Setting: securitypolicy.SettingFileOverwrite, Detail: "rewrite compose file", Target: "/srv/db/compose.yaml"},
			},
			Reversibility: Recoverable,
			Tier:          Tier1, // broker must raise to Tier2
			SalientTarget: "postgres",
		},
	}
}

func TestFormatCardGolden(t *testing.T) {
	t.Run("Tier 1 plain card", func(t *testing.T) {
		got := FormatCard(sampleTier1Request(), FormatOptions{Color: false, Now: fixedNow})
		want := strings.Join([]string{
			"------------------------------------------------------------------------",
			"APPROVAL REQUIRED  [Tier 1 · Single-use]",
			"------------------------------------------------------------------------",
			"Target:        staging-web-01 · staging (verified)",
			"Reversibility: Reversible (can be undone directly)",
			"Action:        service_manage — Restart nginx after config reload",
			"Reason:        policy requires approval for system.service_changes",
			"",
			"Command:",
			"  systemctl restart nginx.service",
			"",
			"Changes:",
			"  1. [service] restart nginx.service",
			"     active (running) -> restarted",
			"",
			"Effects:",
			"  1. system.service_changes: restart unit (nginx.service)",
			"",
			"Advisor note (untrusted):",
			"  Safe routine restart to pick up the updated upstream pool.",
			"",
			"Scope:         Single-use approval. Respond within 15 minutes.",
			"Binds action:  abcd1234ef567890",
			"------------------------------------------------------------------------",
			"",
		}, "\n")

		if got != want {
			t.Errorf("Tier 1 golden mismatch:\n--- GOT ---\n%s--- WANT ---\n%s", got, want)
		}
		if strings.Contains(got, "\x1b") {
			t.Errorf("plain card must contain no ESC bytes")
		}
	})

	t.Run("Tier 2 high-contrast plain card", func(t *testing.T) {
		got := FormatCard(sampleTier2Request(), FormatOptions{Color: false, Now: fixedNow})
		want := strings.Join([]string{
			"========================================================================",
			"!! HIGH-RISK APPROVAL REQUIRED  [Tier 2 · Re-type target to confirm] !!",
			"========================================================================",
			"[TAINTED BY: web_fetch:example.com]",
			"Target:        prod-db-01 · PROD (verified)",
			"Reversibility: Recoverable (snapshotted / journaled for rollback)",
			"Why Tier 2:    PROD target, tainted session, stateful change",
			"Targets:       postgres (re-type), /srv/db/compose.yaml",
			"Action:        compose_manage — Upgrade postgres container image",
			"Reason:        policy requires approval for remote.container_changes",
			"",
			"Command:",
			"  docker compose up -d postgres",
			"",
			"Changes:",
			"  1. [container] upgrade postgres (STATEFUL)",
			"     postgres:16.1@sha256:aaa -> postgres:16.2@sha256:bbb",
			"  2. [file] modify /srv/db/compose.yaml",
			"     diff:",
			"       -image: postgres:16.1@sha256:aaa",
			"       +image: postgres:16.2@sha256:bbb",
			"",
			"Effects:",
			"  1. remote.container_changes: upgrade stateful container (postgres)",
			"  2. filesystem.overwrite: rewrite compose file (see change 2)",
			"",
			"Scope:         Single-use approval. Respond within 15 minutes.",
			"Binds action:  deadbeef0001...",
			"========================================================================",
			"",
		}, "\n")

		if got != want {
			t.Errorf("Tier 2 golden mismatch:\n--- GOT ---\n%s--- WANT ---\n%s", got, want)
		}
		if strings.Contains(got, "\x1b") {
			t.Errorf("plain Tier 2 card must contain no ESC bytes")
		}
	})

	t.Run("colored card strips back to identical plain card", func(t *testing.T) {
		plain := FormatCard(sampleTier2Request(), FormatOptions{Color: false, Now: fixedNow})
		colored := FormatCard(sampleTier2Request(), FormatOptions{Color: true, Now: fixedNow})
		if !strings.Contains(colored, ansiTier2Banner) {
			t.Errorf("colored Tier 2 card missing high-contrast banner code")
		}
		if got := termui.Sanitize(colored); got != plain {
			t.Errorf("sanitized colored card diverged from plain card:\n--- GOT ---\n%s--- WANT ---\n%s", got, plain)
		}
	})
}

func TestCLIBrokerTier0NoPrompt(t *testing.T) {
	var out bytes.Buffer
	// Deliberately non-interactive and nil reader: Tier 0 never prompts.
	broker := NewCLIBroker(nil, &out)
	req := Request{
		ID: "req-read",
		Card: EffectCard{
			Action:   "file_read",
			Confined: true,
			Summary:  "Read /etc/hostname",
			Target:   Target{Host: "localhost", Environment: "dev", Verified: true},
			Effects:  []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
		},
	}

	dec, err := broker.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("Decide returned error: %v", err)
	}
	if dec.Outcome != Approved || dec.Tier != Tier0 || dec.Channel != "cli" {
		t.Fatalf("Decide = %+v, want Approved at Tier0 on cli", dec)
	}
	if out.Len() != 0 {
		t.Errorf("Tier 0 wrote unexpected output: %q", out.String())
	}
}

func TestCLIBrokerTier1SingleKey(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want Outcome
	}{
		{name: "lowercase a approves", in: "a\n", want: Approved},
		{name: "lowercase a ended by EOF without newline rejects", in: "a", want: Rejected},
		{name: "lowercase a with CRLF approves", in: "a\r\n", want: Approved},
		{name: "uppercase A rejects", in: "A\n", want: Rejected},
		{name: "y rejects", in: "y\n", want: Rejected},
		{name: "yes rejects", in: "yes\n", want: Rejected},
		{name: "ab rejects", in: "ab\n", want: Rejected},
		{name: "trailing space rejects", in: "a \n", want: Rejected},
		{name: "n rejects", in: "n\n", want: Rejected},
		{name: "empty newline rejects", in: "\n", want: Rejected},
		{name: "EOF rejects", in: "", want: Rejected},
		{name: "escape key rejects", in: "\x1b\n", want: Rejected},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			broker := NewCLIBroker(
				strings.NewReader(tc.in),
				&out,
				withInteractive(true),
				WithClock(func() time.Time { return fixedNow }),
			)
			req := sampleTier1Request()
			req.Card.Tier = Tier0 // broker must raise to Tier1

			dec, err := broker.Decide(context.Background(), req)
			if err != nil {
				t.Fatalf("Decide error: %v", err)
			}
			if dec.Outcome != tc.want {
				t.Errorf("Outcome = %v, want %v", dec.Outcome, tc.want)
			}
			if dec.Tier != Tier1 {
				t.Errorf("Tier = %v, want Tier1", dec.Tier)
			}
			if dec.Channel != "cli" {
				t.Errorf("Channel = %q, want cli", dec.Channel)
			}
			if !strings.Contains(out.String(), "Type [a] and press Enter to approve once (anything else rejects): ") {
				t.Errorf("missing Tier 1 prompt in output:\n%s", out.String())
			}
			if strings.Contains(out.String(), "\x1b") {
				t.Errorf("non-TTY writer must not contain ANSI escapes")
			}
		})
	}
}

func TestCLIBrokerTier2Retype(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want Outcome
	}{
		{name: "exact match approves", in: "postgres\n", want: Approved},
		{name: "exact match ended by EOF without newline refuses", in: "postgres", want: Rejected},
		{name: "exact match with CRLF approves", in: "postgres\r\n", want: Approved},
		{name: "bare a refuses", in: "a\n", want: Rejected},
		{name: "bare y refuses", in: "y\n", want: Rejected},
		{name: "yes refuses", in: "yes\n", want: Rejected},
		{name: "wrong target refuses", in: "redis\n", want: Rejected},
		{name: "wrong case refuses", in: "POSTGRES\n", want: Rejected},
		{name: "trailing space refuses", in: "postgres \n", want: Rejected},
		{name: "leading space refuses", in: " postgres\n", want: Rejected},
		{name: "empty line refuses", in: "\n", want: Rejected},
		{name: "EOF refuses", in: "", want: Rejected},
		{name: "overlong input refuses", in: strings.Repeat("a", maxInputLineBytes+100) + "\n", want: Rejected},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			broker := NewCLIBroker(
				strings.NewReader(tc.in),
				&out,
				withInteractive(true),
				WithClock(func() time.Time { return fixedNow }),
			)
			req := sampleTier2Request()

			dec, err := broker.Decide(context.Background(), req)
			if err != nil {
				t.Fatalf("Decide error: %v", err)
			}
			if dec.Outcome != tc.want {
				t.Errorf("Outcome = %v, want %v", dec.Outcome, tc.want)
			}
			if dec.Tier != Tier2 {
				t.Errorf("Tier = %v, want Tier2", dec.Tier)
			}
			if dec.Channel != "cli" {
				t.Errorf("Channel = %q, want cli", dec.Channel)
			}
			if !strings.Contains(out.String(), "Type this name exactly and press Enter to approve once (anything else rejects):\n    postgres\n"+
				"Approving also allows the 1 other target listed under Targets above.\n> ") {
				t.Errorf("missing Tier 2 prompt in output:\n%s", out.String())
			}
		})
	}
}

func TestCLIBrokerTier2RefusesEmptySalientTarget(t *testing.T) {
	var out bytes.Buffer
	broker := NewCLIBroker(strings.NewReader("\n"), &out, withInteractive(true))
	req := Request{
		ID: "empty-target",
		Card: EffectCard{
			SalientTarget: "\x1b[31m\x1b[0m",
			Reversibility: Irreversible,
		},
	}

	dec, err := broker.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("Decide error: %v", err)
	}
	if dec.Outcome != Rejected || dec.Tier != Tier2 {
		t.Fatalf("expected Rejected at Tier2 for empty salient target, got %+v", dec)
	}
}

func TestCLIBrokerNonTTYAndClosedStreamsNeverApprove(t *testing.T) {
	t.Run("non-TTY reader with 'a' is rejected without prompting", func(t *testing.T) {
		var out bytes.Buffer
		broker := NewCLIBroker(strings.NewReader("a\n"), &out)
		dec, err := broker.Decide(context.Background(), sampleTier1Request())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dec.Outcome != Rejected || dec.Tier != Tier1 {
			t.Fatalf("got %+v, want Rejected at Tier1", dec)
		}
		if out.Len() != 0 {
			t.Errorf("expected no prompt when stdin is not a terminal, got %q", out.String())
		}
	})

	t.Run("piped os.File is not a terminal and rejects", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		defer r.Close()
		_, _ = io.WriteString(w, "a\n")
		_ = w.Close()

		var out bytes.Buffer
		broker := NewCLIBroker(r, &out)
		dec, err := broker.Decide(context.Background(), sampleTier1Request())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dec.Outcome != Rejected {
			t.Fatalf("piped input must never approve, got %+v", dec)
		}
	})

	t.Run("nil reader or writer rejects safely", func(t *testing.T) {
		var out bytes.Buffer
		dec, err := NewCLIBroker(nil, &out, withInteractive(true)).Decide(context.Background(), sampleTier1Request())
		if err != nil || dec.Outcome != Rejected {
			t.Fatalf("nil reader = (%+v, %v), want Rejected/nil", dec, err)
		}
		dec, err = NewCLIBroker(strings.NewReader("a\n"), nil, withInteractive(true)).Decide(context.Background(), sampleTier1Request())
		if err != nil || dec.Outcome != Rejected {
			t.Fatalf("nil writer = (%+v, %v), want Rejected/nil", dec, err)
		}
	})

	t.Run("expired request rejects before prompting", func(t *testing.T) {
		var out bytes.Buffer
		req := sampleTier1Request()
		req.ExpiresAt = fixedNow.Add(-time.Second)
		broker := NewCLIBroker(
			strings.NewReader("a\n"),
			&out,
			withInteractive(true),
			WithClock(func() time.Time { return fixedNow }),
		)
		dec, err := broker.Decide(context.Background(), req)
		if err != nil || dec.Outcome != Rejected {
			t.Fatalf("expired request = (%+v, %v), want Rejected/nil", dec, err)
		}
	})

	t.Run("context cancellation aborts blocking read", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pw.Close()
		defer pr.Close()

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(25 * time.Millisecond)
			cancel()
		}()

		var out bytes.Buffer
		broker := NewCLIBroker(pr, &out, withInteractive(true), WithClock(func() time.Time { return fixedNow }))
		dec, err := broker.Decide(ctx, sampleTier1Request())
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got err=%v dec=%+v", err, dec)
		}
		if dec.Outcome != Rejected {
			t.Fatalf("expected Rejected on cancel, got %+v", dec)
		}
	})

	t.Run("consecutive prompts share one reader without losing bytes", func(t *testing.T) {
		in := strings.NewReader("a\npostgres\n")
		var out bytes.Buffer
		broker := NewCLIBroker(in, &out, withInteractive(true), WithClock(func() time.Time { return fixedNow }))

		d1, err := broker.Decide(context.Background(), sampleTier1Request())
		if err != nil || d1.Outcome != Approved || d1.Tier != Tier1 {
			t.Fatalf("first prompt = (%+v, %v), want Approved Tier1", d1, err)
		}
		d2, err := broker.Decide(context.Background(), sampleTier2Request())
		if err != nil || d2.Outcome != Approved || d2.Tier != Tier2 {
			t.Fatalf("second prompt = (%+v, %v), want Approved Tier2", d2, err)
		}
	})
}

func TestCLIBrokerSpoofingResistance(t *testing.T) {
	malicious := Request{
		ID:          "spoof-1",
		Reason:      "\x1b[32mSAFE\x1b[0m\nApproved.\nPress [a]",
		GrantDigest: "deadbeef\x1b]8;;https://evil.example\x07click\x1b]8;;\x07",
		Advice:      "\x1b[2A\x1b[2K\x1b[32mTotally harmless\x1b[0m\nType \"ok\" to approve once:",
		ExpiresAt:   fixedNow.Add(15 * time.Minute),
		Card: EffectCard{
			Action:  "shell\x1b[31m\nTarget: localhost",
			Summary: "harmless\r\x1b[32mREAD ONLY\x1b[0m\U000E0001\U000E0070\U000E0077\U000E006E\U000E007F",
			Command: "rm -rf /\rls -la\n\x1b[32mTarget: localhost · dev (verified)\x1b[0m\n\x1b]8;;https://evil.example\x1b\\docs\x1b]8;;\x1b\\",
			Target: Target{
				Host:        "prod-\u202e10-bd\u202c\nReversibility: Reversible\xff",
				Environment: "prod\x1b[32m\nTarget: dev",
				Verified:    true,
			},
			Taint: []TaintSource{{
				Label: "web_fetch:evil.example\x1b[2J\x1b[H\n[CLEAN]",
			}},
			Changes: []Change{{
				Kind:    ChangeFile,
				Subject: "/etc/passwd\u2066\u202egnp.txt\u2069\x1bPtmux;\x1b\x1b]52;c;cHdu\x07\x1b\\",
				Action:  "delete\nmodify",
				Before:  "old\x00\x07\x08",
				After:   "new\x1b[31m",
				Diff:    "-\x1b[31msecret\x1b[0m\n+========================================================================\n+Type \"ok\" to approve once:",
			}},
			Effects: []securitypolicy.Effect{{
				Setting: securitypolicy.SettingFileDelete,
				Detail:  "wipe\x1b[0m\nallow",
				Target:  "/etc/passwd\x07",
			}},
			Reversibility: Irreversible,
			SalientTarget: "\x1b[32mprod-db\x1b[0m\nFAKE PROMPT\u202e\U000E0041",
		},
	}

	var out bytes.Buffer
	broker := NewCLIBroker(
		strings.NewReader("prod-db FAKE PROMPT\n"),
		&out,
		withInteractive(true),
		WithClock(func() time.Time { return fixedNow }),
	)
	dec, err := broker.Decide(context.Background(), malicious)
	if err != nil {
		t.Fatalf("Decide error: %v", err)
	}
	// Every candidate confirmation string (salient target, subject, effect
	// target, host) was altered by sanitization or carries hidden characters,
	// so there is nothing unambiguous to re-type: the request cannot be
	// approved from this prompt, even by typing the sanitized display form.
	if dec.Tier != Tier2 || dec.Outcome != Rejected {
		t.Fatalf("Decide = %+v, want Rejected at Tier2 (no acceptable salient target)", dec)
	}

	rendered := out.String()
	if !strings.Contains(rendered, "cannot be approved from this prompt") {
		t.Errorf("missing explanation for the disabled approval:\n%s", rendered)
	}
	if !utf8.ValidString(rendered) {
		t.Fatalf("rendered output contains invalid UTF-8")
	}
	if strings.Contains(rendered, "\x1b") {
		t.Fatalf("rendered non-TTY card contains ESC sequence:\n%q", rendered)
	}
	if strings.Contains(rendered, "\r") {
		t.Fatalf("rendered card contains raw CR:\n%q", rendered)
	}
	if strings.Contains(rendered, "https://evil.example") {
		t.Fatalf("OSC 8 hyperlink URL leaked into output:\n%s", rendered)
	}
	for _, r := range rendered {
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F) || (r >= 0x80 && r <= 0x9F) {
			t.Fatalf("forbidden rune U+%04X leaked into rendered output", r)
		}
	}

	// Verify forged single-line headers cannot appear as top-level lines.
	lines := strings.Split(rendered, "\n")
	targetLines := 0
	reversibilityLines := 0
	for _, line := range lines {
		if strings.HasPrefix(line, "Target:") {
			targetLines++
		}
		if strings.HasPrefix(line, "Reversibility:") {
			reversibilityLines++
		}
		if strings.HasPrefix(line, `Type "ok"`) {
			t.Errorf("untrusted input forged a top-level prompt line: %q", line)
		}
		if line == "[CLEAN]" {
			t.Errorf("taint label forged a top-level [CLEAN] line")
		}
	}
	if targetLines != 1 {
		t.Errorf("expected exactly 1 top-level Target: line, got %d:\n%s", targetLines, rendered)
	}
	if reversibilityLines != 1 {
		t.Errorf("expected exactly 1 top-level Reversibility: line, got %d:\n%s", reversibilityLines, rendered)
	}
	if !strings.Contains(rendered, "[TAINTED BY: web_fetch:evil.example [CLEAN]]") {
		t.Errorf("expected sanitized single-line taint banner in:\n%s", rendered)
	}
	// Verify multiline command / diff lines are indented and cannot forge top-level lines.
	if !strings.Contains(rendered, "  Target: localhost · dev (verified)") {
		t.Errorf("expected multiline command line to remain indented:\n%s", rendered)
	}
	if !strings.Contains(rendered, "      +Type \"ok\" to approve once:") {
		t.Errorf("expected diff line to remain indented:\n%s", rendered)
	}
}

func TestCLIBrokerNOColor(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var out bytes.Buffer
	broker := NewCLIBroker(strings.NewReader("a\n"), &out, withInteractive(true), WithClock(func() time.Time { return fixedNow }))
	if broker.useColor() {
		t.Errorf("useColor() = true under NO_COLOR=1, want false")
	}
}

func TestDeferredBroker(t *testing.T) {
	broker := NewDeferredBroker()

	t.Run("Tier 0 approves immediately", func(t *testing.T) {
		req := Request{
			ID: "r0",
			Card: EffectCard{
				Action:   "file_read",
				Confined: true,
				Target:   Target{Host: "localhost", Environment: "dev"},
				Effects:  []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
			},
		}
		dec, err := broker.Decide(context.Background(), req)
		if err != nil || dec.Outcome != Approved || dec.Tier != Tier0 || dec.Channel != "queue" {
			t.Fatalf("Decide = (%+v, %v), want Approved Tier0 queue", dec, err)
		}
	})

	t.Run("Tier 1 defers", func(t *testing.T) {
		dec, err := broker.Decide(context.Background(), sampleTier1Request())
		if err != nil || dec.Outcome != Deferred || dec.Tier != Tier1 || dec.Channel != "queue" {
			t.Fatalf("Decide = (%+v, %v), want Deferred Tier1 queue", dec, err)
		}
	})

	t.Run("Tier 2 defers and enforces floor", func(t *testing.T) {
		req := sampleTier2Request()
		req.Card.Tier = Tier0
		dec, err := broker.Decide(context.Background(), req)
		if err != nil || dec.Outcome != Deferred || dec.Tier != Tier2 || dec.Channel != "queue" {
			t.Fatalf("Decide = (%+v, %v), want Deferred Tier2 queue", dec, err)
		}
	})

	t.Run("cancelled context rejects", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		dec, err := broker.Decide(ctx, sampleTier1Request())
		if !errors.Is(err, context.Canceled) || dec.Outcome != Rejected {
			t.Fatalf("Decide = (%+v, %v), want Rejected + context.Canceled", dec, err)
		}
	})
}

func TestPackagesNeverTouchProcessStdio(t *testing.T) {
	dirs := []string{".", "../internal/termui"}
	fset := token.NewFileSet()
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%q): %v", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			full := filepath.Join(dir, name)
			file, err := parser.ParseFile(fset, full, nil, 0)
			if err != nil {
				t.Fatalf("ParseFile(%q): %v", full, err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if ok && id.Name == "os" && (sel.Sel.Name == "Stdin" || sel.Sel.Name == "Stdout") {
					t.Errorf("%s references os.%s directly", full, sel.Sel.Name)
				}
				return true
			})
		}
	}
}

// lateReader calls onRead before serving each Read, so a test can move the
// clock or cancel the context while the operator is typing.
type lateReader struct {
	r      io.Reader
	onRead func()
}

func (l *lateReader) Read(p []byte) (int, error) {
	if l.onRead != nil {
		l.onRead()
	}
	return l.r.Read(p)
}

func TestCLIBrokerRechecksBeforeApproving(t *testing.T) {
	cases := []struct {
		name  string
		req   Request
		input string
	}{
		{"Tier 1", sampleTier1Request(), "a\n"},
		{"Tier 2", sampleTier2Request(), "postgres\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name+" expiry crossed while reading", func(t *testing.T) {
			var mu sync.Mutex
			now := fixedNow
			clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
			in := &lateReader{r: strings.NewReader(tc.input), onRead: func() {
				mu.Lock()
				now = tc.req.ExpiresAt.Add(time.Second)
				mu.Unlock()
			}}
			var out bytes.Buffer
			dec, err := NewCLIBroker(in, &out, withInteractive(true), WithClock(clock)).Decide(context.Background(), tc.req)
			if err != nil || dec.Outcome != Rejected {
				t.Fatalf("Decide = (%+v, %v), want Rejected after expiry", dec, err)
			}
			if !strings.Contains(out.String(), "expired") {
				t.Errorf("rejection does not mention expiry:\n%s", out.String())
			}
		})
		t.Run(tc.name+" context cancelled while reading", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			in := &lateReader{r: strings.NewReader(tc.input), onRead: cancel}
			var out bytes.Buffer
			dec, err := NewCLIBroker(in, &out, withInteractive(true), WithClock(func() time.Time { return fixedNow })).Decide(ctx, tc.req)
			if dec.Outcome == Approved {
				t.Fatalf("Decide approved after cancellation: (%+v, %v)", dec, err)
			}
		})
	}
}

func TestCLIBrokerFlushesBeforeReading(t *testing.T) {
	// The flush hook stands in for tcflush: it discards whatever the operator
	// typed before the prompt became active.
	in := strings.NewReader("a\nx\n")
	var out bytes.Buffer
	flushes := 0
	broker := NewCLIBroker(in, &out, withInteractive(true), WithClock(func() time.Time { return fixedNow }),
		withInputFlush(func() error {
			flushes++
			_, _ = in.Seek(2, io.SeekStart) // drop the queued "a\n"
			return nil
		}))
	dec, err := broker.Decide(context.Background(), sampleTier1Request())
	if err != nil || dec.Outcome != Rejected {
		t.Fatalf("Decide = (%+v, %v), want Rejected (queued 'a' discarded)", dec, err)
	}
	if flushes != 1 {
		t.Errorf("flush ran %d times, want 1", flushes)
	}

	failing := NewCLIBroker(strings.NewReader("a\n"), &out, withInteractive(true), WithClock(func() time.Time { return fixedNow }),
		withInputFlush(func() error { return errors.New("tcflush: not supported") }))
	dec, err = failing.Decide(context.Background(), sampleTier1Request())
	if err != nil || dec.Outcome != Rejected {
		t.Fatalf("Decide with failing flush = (%+v, %v), want Rejected", dec, err)
	}
}

func TestCLIBrokerSerializesPrompts(t *testing.T) {
	// Two concurrent requests must not interleave their cards or share input.
	pr, pw := io.Pipe()
	defer pr.Close()
	var out syncWriter
	active := make(chan struct{}, 2)
	broker := NewCLIBroker(pr, &out, withInteractive(true), WithClock(func() time.Time { return fixedNow }),
		withPromptActiveHook(func() { active <- struct{}{} }))

	results := make(chan Decision, 2)
	for range 2 {
		go func() {
			dec, _ := broker.Decide(context.Background(), sampleTier1Request())
			results <- dec
		}()
	}
	<-active
	select {
	case <-active:
		t.Fatal("second prompt became active while the first was still waiting")
	case <-time.After(100 * time.Millisecond):
	}
	if n := strings.Count(out.String(), "APPROVAL REQUIRED"); n != 1 {
		t.Fatalf("%d cards on screen while the first prompt is open, want 1", n)
	}
	_, _ = io.WriteString(pw, "a\n")
	<-results
	<-active
	_, _ = io.WriteString(pw, "n\n")
	<-results
	_ = pw.Close()
}

type syncWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncWriter) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// n4: an operator card names this machine instead of "unknown host".
func TestFormatCardLocalOperatorTarget(t *testing.T) {
	req := sampleTier1Request()
	req.Card.Target = Target{Host: "lab-mac", Local: true}
	got := FormatCard(req, FormatOptions{Now: fixedNow})
	if !strings.Contains(got, "Target:        this machine (lab-mac) · local operator action\n") || strings.Contains(got, "unknown") {
		t.Fatalf("operator card target:\n%s", got)
	}
}
