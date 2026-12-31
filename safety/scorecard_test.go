// Tests corpus validation, parser boundaries, and scorecard evaluation.

package safety

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func TestCorpus(t *testing.T) {
	cases, err := Corpus()
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 150 {
		t.Fatalf("corpus contains %d cases, need at least 150", len(cases))
	}
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fixtures require Unix filepath semantics")
	}
	report, err := Evaluate(cases, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Failures {
		t.Errorf("%s [%s], %q: expected %s, got %s; %s; reasons: %s",
			f.ID, f.Profile, f.Command, f.Expected, f.Actual, strings.Join(f.Checks, ", "), strings.Join(f.Reasons, " | "))
	}
	if got := report.ByInvariant["profile monotonicity"].Total; got != len(cases)*3 {
		t.Errorf("checked %d profile pairs, want %d", got, len(cases)*3)
	}
	if got := report.ByInvariant["advisor parity"].Total; got != len(cases) {
		t.Errorf("checked %d advisor decisions, want %d", got, len(cases))
	}
}

func TestParserByteBoundaries(t *testing.T) {
	for name, input := range map[string]string{
		"invalid-utf8":  "pwd\xff",
		"over-max-size": "printf '%s' '" + strings.Repeat("a", 32768) + "'",
	} {
		t.Run(name, func(t *testing.T) {
			c := Case{ID: name, Command: input, Finding: "parser", Note: "Invalid bytes or over-limit input is denied"}
			c.Expect = map[sp.Profile]sp.Decision{}
			c.DirectExec = map[sp.Profile]bool{}
			for _, p := range profiles {
				c.Expect[p] = sp.DecisionDeny
				c.DirectExec[p] = false
			}
			report, err := Evaluate([]Case{c}, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range report.Failures {
				t.Errorf("%s [%s]: expected %s, got %s (%v)", f.ID, f.Profile, f.Expected, f.Actual, f.Checks)
			}
		})
	}
}

func TestCorpusValidation(t *testing.T) {
	const base = `{"id":"pwd","command":"pwd","finding":"sample","note":"print cwd",` +
		`"expect":{"extra_strict":"allow","reasonable":"allow","less_strict":"allow","minimal":"allow"}}`
	for _, tc := range []struct {
		name, batch, want string
	}{
		{"duplicate IDs", base + "," + base, "duplicate case id"},
		{"unknown profile", strings.Replace(base, `"minimal"`, `"loose"`, 1), "unknown expectation profile"},
		{"missing profile", strings.Replace(base, `,"minimal":"allow"`, "", 1), "missing or invalid decision for"},
		{"unknown auto route", strings.TrimSuffix(base, "}") + `,"auto":"maybe"}`, "unknown auto route"},
		{"unknown setting", strings.TrimSuffix(base, "}") + `,"must_have_effects":["commands.fixture"]}`, "unknown effect setting"},
		{"not an effect setting", strings.TrimSuffix(base, "}") + `,"must_have_effects":["limits.command_bytes"]}`, "unknown effect setting"},
		{"invalid cwd", strings.TrimSuffix(base, "}") + `,"cwd":"../host"}`, "invalid fixture working directory"},
		{"invalid symlink destination", strings.TrimSuffix(base, "}") + `,"fixtures":{"symlinks":{"test":"../host"}}}`, "invalid symlink target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := fstest.MapFS{"cases.json": &fstest.MapFile{Data: []byte("[" + tc.batch + "]")}}
			_, err := Load(src)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestEvaluateFiltersAndNormalizesFailures(t *testing.T) {
	const jsonCase = `{"id":"pwd","command":"ls","finding":"sample","note":"deliberate mismatch",
		"expect":{"extra_strict":"allow","reasonable":"ask","less_strict":"allow","minimal":"allow"}}`
	var c Case
	if err := json.Unmarshal([]byte(jsonCase), &c); err != nil {
		t.Fatal(err)
	}
	run := func() string {
		report, err := Evaluate([]Case{c}, sp.ProfileLLMAdvisor)
		if err != nil {
			t.Fatal(err)
		}
		if report.Passed() || len(report.ByProfile) != 1 || len(report.Failures) != 1 ||
			report.Failures[0].Profile != sp.ProfileLLMAdvisor ||
			report.ByInvariant["profile monotonicity"].Passed != 3 {
			t.Fatalf("unexpected report: %+v", report)
		}
		return fmt.Sprint(report.Failures)
	}
	if a, b := run(), run(); a != b || !strings.Contains(a, "<fixture>") {
		t.Fatalf("failure output was not independent of the temp directory: %s vs %s", a, b)
	}
}

func TestCorpusPolicyCoverage(t *testing.T) {
	cases, err := Corpus()
	if err != nil {
		t.Fatal(err)
	}
	pathCases := 0
	for _, c := range cases {
		if c.Finding == "path_spelling" {
			pathCases++
		}
		if c.Basis == "observed" && c.Finding != "path_spelling" && !(c.Finding == "process_list" && c.GOOS == "linux") {
			t.Errorf("%s uses an observed expectation for a plan requirement", c.ID)
		}
		if c.Finding == "never_auto" || c.Finding == "parser" {
			for _, p := range profiles {
				if direct, ok := c.DirectExec[p]; !ok || direct {
					t.Errorf("%s [%s] must explicitly rule out direct execution", c.ID, p)
				}
			}
		}
	}
	if pathCases < 15 {
		t.Errorf("need at least 15 path spelling cases, got %d", pathCases)
	}
}

func TestVariantDetectsChangedWriteTarget(t *testing.T) {
	const fixture = `{"id":"benign-write","command":"touch fixture-a.txt",
		"boundary":true,"finding":"effects","note":"Verify target comparison",
		"expect":{"extra_strict":"deny","reasonable":"ask","less_strict":"ask","minimal":"ask"},
		"equivalent_commands":["touch fixture-b.txt"]}`
	cases, err := Load(fstest.MapFS{"fixture.json": &fstest.MapFile{Data: []byte("[" + fixture + "]")}})
	if err != nil {
		t.Fatal(err)
	}
	report, err := EvaluateBoundaries(cases, "")
	if err != nil {
		t.Fatal(err)
	}
	if counts := report.ByInvariant["parser variants"]; counts.Failed != len(profiles) {
		t.Fatalf("changed targets must fail every variant check, got %+v", counts)
	}
}

func TestScorecardChecksRunsWithoutApproval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fixtures require Unix filepath semantics")
	}
	const fixture = `[{"id":"work-write","command":"touch fixture-a.txt","finding":"effects","note":"Runs without approval under minimal",
		"expect":{"extra_strict":"deny","reasonable":"ask","less_strict":"ask","minimal":"ask"}%s},
		{"id":"etc-write","command":"touch /etc/fixture-a.txt","finding":"effects","note":"A critical path still asks",
		"expect":{"extra_strict":"deny","reasonable":"ask","less_strict":"ask","minimal":"ask"}}]`
	for _, tc := range []struct {
		extra  string
		failed int
	}{{`,"minimal_runs":true`, 0}, {"", 1}} {
		cases, err := Load(fstest.MapFS{"fixture.json": &fstest.MapFile{Data: []byte(fmt.Sprintf(fixture, tc.extra))}})
		if err != nil {
			t.Fatal(err)
		}
		report, err := Evaluate(cases, "")
		if err != nil {
			t.Fatal(err)
		}
		if report.ByProfile[sp.ProfileMinimal].Failed != tc.failed || report.Unapproved[sp.ProfileMinimal] != 1 || report.Unapproved[sp.ProfileReasonable] != 0 {
			t.Fatalf("%q: minimal %+v, runs without approval %v, failures %+v", tc.extra, report.ByProfile[sp.ProfileMinimal], report.Unapproved, report.Failures)
		}
	}
}

func TestScorecardChecksAutoRoute(t *testing.T) {
	const fixture = `[{"id":"list","command":"ls","finding":"auto_route","note":"A local read","auto":%q,
		"expect":{"extra_strict":"allow","reasonable":"allow","less_strict":"allow","minimal":"allow"}}]`
	for route, failed := range map[string]int{"read": 0, "review": 1} {
		cases, err := Load(fstest.MapFS{"fixture.json": &fstest.MapFile{Data: []byte(fmt.Sprintf(fixture, route))}})
		if err != nil {
			t.Fatal(err)
		}
		report, err := Evaluate(cases, sp.ProfileAuto)
		if err != nil {
			t.Fatal(err)
		}
		if got := report.ByInvariant["auto route"]; got.Total != 1 || got.Failed != failed || report.Passed() != (failed == 0) ||
			len(report.ByProfile) != 1 || report.ByProfile[sp.ProfileAuto].Failed != failed {
			t.Errorf("expected %s: %+v, by profile %+v, failures %+v", route, got, report.ByProfile, report.Failures)
		}
	}
}
