package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/safety"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func TestSafetyCommands(t *testing.T) {
	for _, name := range []string{"scorecard", "redteam"} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			cmd := newSafetyCmd()
			cmd.SetOut(&out)
			cmd.SetArgs([]string{name, "--json", "--profile", "extra_strict"})
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			var report safety.Scorecard
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if !report.Passed() || len(report.ByProfile) != 1 {
				t.Fatalf("unexpected report: %+v", report)
			}
			if got := report.ByProfile[sp.ProfileExtraStrict].Total; got != report.CaseCount {
				t.Errorf("profile count %d differs from case count %d", got, report.CaseCount)
			}
			if name == "redteam" && report.ByInvariant["parser variants"].Passed != 24 {
				t.Errorf("parser variants = %+v", report.ByInvariant["parser variants"])
			}
			if _, everyday := report.ByFinding["everyday"]; everyday != (name == "scorecard") {
				t.Errorf("%s got unexpected findings: %v", name, report.ByFinding)
			}
		})
	}
}

func TestSafetyRejectsUnknownProfile(t *testing.T) {
	cmd := newSafetyCmd()
	cmd.SetArgs([]string{"scorecard", "--profile", "invalid\x1b[31m\nprofile"})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetOut(&bytes.Buffer{})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "unknown profile") || strings.ContainsAny(err.Error(), "\x1b\n") {
		t.Fatalf("unexpected error: %q", err)
	}
}

func TestSafetyReportSanitization(t *testing.T) {
	report := safety.Scorecard{
		CaseCount: 1,
		ByFinding: map[string]safety.Counts{"sample\nextra": {Total: 1, Failed: 1}},
		Failures: []safety.Failure{{
			ID: "sample\trow", Command: "pwd\n\x1b[31mSECOND", Profile: sp.ProfileReasonable,
			Expected: sp.DecisionDeny, Actual: sp.DecisionAsk,
			Checks: []string{"decision\r"}, Reasons: []string{"reason\nnext"},
		}},
	}
	sanitizeSafetyReport(&report)
	var out bytes.Buffer
	if err := writeSafetyTable(&out, report); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.ContainsAny(got, "\x1b\r") || !strings.Contains(got, "deny → ask  pwd SECOND") ||
		!strings.Contains(got, "sample extra") || !strings.Contains(got, "reason next") {
		t.Fatalf("unexpected table: %q", got)
	}
}
