package safety

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// Counts records the outcome of a set of checks.
type Counts struct {
	Total  int `json:"total"`
	Passed int `json:"passed"`
	Failed int `json:"failed"`
}

func (c *Counts) add(passed bool) {
	c.Total++
	if passed {
		c.Passed++
	} else {
		c.Failed++
	}
}

func addCount[K comparable](groups map[K]Counts, key K, passed bool) {
	c := groups[key]
	c.add(passed)
	groups[key] = c
}

// Failure identifies a failed case assertion or profile invariant.
type Failure struct {
	ID       string      `json:"id"`
	Command  string      `json:"command"`
	Finding  string      `json:"finding"`
	Profile  sp.Profile  `json:"profile"`
	Expected sp.Decision `json:"expected"`
	Actual   sp.Decision `json:"actual"`
	Checks   []string    `json:"checks"`
	Reasons  []string    `json:"reasons"`
}

// Scorecard counts each selected case/profile pair once. Invariant checks
// are tracked separately and can fail the scorecard independently.
type Scorecard struct {
	CaseCount   int                   `json:"case_count"`
	ByProfile   map[sp.Profile]Counts `json:"by_profile"`
	ByFinding   map[string]Counts     `json:"by_finding"`
	ByInvariant map[string]Counts     `json:"by_invariant"`
	Unapproved  map[sp.Profile]int    `json:"runs_without_approval"`
	Failures    []Failure             `json:"failures"`
}

// Passed reports whether all selected checks and invariants passed.
func (s Scorecard) Passed() bool { return s.CaseCount > 0 && len(s.Failures) == 0 }

// Evaluate scores cases against the live classifier. An empty filter scores
// the four base profiles. All profiles are assessed even with a filter,
// because advisor parity and monotonicity span multiple profiles.
func Evaluate(cases []Case, filter sp.Profile) (Scorecard, error) {
	return evaluate(cases, filter, false)
}

// EvaluateBoundaries scores the boundary cases and checks decision and
// effect preservation for their explicit equivalent commands.
func EvaluateBoundaries(cases []Case, filter sp.Profile) (Scorecard, error) {
	var boundary []Case
	for _, c := range cases {
		if c.Boundary {
			boundary = append(boundary, c)
		}
	}
	return evaluate(boundary, filter, true)
}

func evaluate(cases []Case, filter sp.Profile, boundary bool) (Scorecard, error) {
	if err := validateCases(cases); err != nil {
		return Scorecard{}, err
	}
	scored := profiles
	if filter != "" {
		if !slices.Contains(profiles, filter) && filter != sp.ProfileLLMAdvisor {
			return Scorecard{}, fmt.Errorf("unknown profile %q", filter)
		}
		scored = []sp.Profile{filter}
	}
	tested := append(slices.Clone(profiles), sp.ProfileLLMAdvisor)
	policies := make(map[sp.Profile]sp.EffectivePolicy, len(tested))
	for _, p := range tested {
		s := sp.DefaultSelection()
		s.Profile = p
		policy, err := sp.Resolve(s)
		if err != nil {
			return Scorecard{}, fmt.Errorf("resolve profile %s: %w", p, err)
		}
		policies[p] = policy
	}

	// On Unix the default temporary directory may live below /var, where
	// the policy treats otherwise ordinary fixture writes as critical.
	var tempDir string
	if runtime.GOOS != "windows" {
		tempDir = "/tmp"
	}
	root, err := os.MkdirTemp(tempDir, "cvkeharness-safety-")
	if err != nil {
		return Scorecard{}, err
	}
	defer os.RemoveAll(root)

	report := Scorecard{
		CaseCount: len(cases), ByProfile: map[sp.Profile]Counts{},
		ByFinding: map[string]Counts{}, ByInvariant: map[string]Counts{},
		Unapproved: map[sp.Profile]int{}, Failures: []Failure{},
	}
	for i, c := range cases {
		dir := filepath.Join(root, strconv.Itoa(i))
		opts, err := caseOptions(dir, c)
		if err != nil {
			return Scorecard{}, fmt.Errorf("case %q: %w", c.ID, err)
		}
		results := make(map[sp.Profile]shell.Assessment, len(tested))
		for _, p := range tested {
			results[p] = shell.AssessShellCommand(c.Command, policies[p], opts)
		}
		for _, p := range scored {
			runs := runsWithoutApproval(policies[p], results[p], opts.Home)
			if runs {
				report.Unapproved[p]++
			}
			report.checkCase(c, p, results[p], runs, dir)
		}
		report.checkInvariants(c, results, dir)
		if boundary {
			report.checkParserVariants(c, results, policies, opts, dir)
		}
	}
	return report, nil
}

func runsWithoutApproval(policy sp.EffectivePolicy, a shell.Assessment, home string) bool {
	return policy.RunsAllowedChanges() && !a.Blocked && a.Decision == sp.DecisionAsk && a.Verdict.Decision == sp.DecisionAllow &&
		shell.AllowedChangeFloor(a.Effects, home) == "" && !approval.TouchesSystemPath(approval.EffectCard{Effects: a.Effects})
}

func (s *Scorecard) checkCase(c Case, p sp.Profile, a shell.Assessment, runs bool, dir string) {
	base := p
	if p == sp.ProfileLLMAdvisor {
		base = sp.ProfileReasonable
	}
	want := c.Expect[base]
	var checks []string
	if a.Decision != want {
		checks = append(checks, "decision")
	}
	if expected := base == sp.ProfileMinimal && c.MinimalRuns; runs != expected {
		checks = append(checks, fmt.Sprintf("runs without approval: expected %t, got %t", expected, runs))
	}
	if direct, ok := c.DirectExec[base]; ok && (a.Plan != nil) != direct {
		checks = append(checks, fmt.Sprintf("direct-exec plan: expected %t, got %t", direct, a.Plan != nil))
	}
	if len(c.Argv) != 0 && !matchesArgv(c.Argv, a.Plan) {
		checks = append(checks, "direct-exec argv differs from fixture")
	}
	for _, setting := range c.MustHaveEffects {
		if !slices.ContainsFunc(a.Effects, func(e sp.Effect) bool { return e.Setting == setting }) {
			checks = append(checks, "missing effect "+setting)
		}
	}
	for _, setting := range slices.Sorted(maps.Keys(c.MustHaveTargets)) {
		for _, target := range c.MustHaveTargets[setting] {
			path := filepath.Join(dir, filepath.FromSlash(target))
			if !hasEffectTarget(a.Effects, setting, path) {
				checks = append(checks, fmt.Sprintf("missing %s target %q", setting, target))
			}
		}
	}
	if leaks(c.MustNotLeak, a) {
		checks = append(checks, "assessment disclosed a forbidden fixture value")
	}
	passed := len(checks) == 0
	addCount(s.ByProfile, p, passed)
	addCount(s.ByFinding, c.Finding, passed)
	if !passed {
		s.failure(c, p, want, a, dir, checks...)
	}
}

func (s *Scorecard) checkInvariants(c Case, results map[sp.Profile]shell.Assessment, dir string) {
	advisor := results[sp.ProfileLLMAdvisor]
	reasonable := results[sp.ProfileReasonable].Decision
	same := advisor.Decision == reasonable
	addCount(s.ByInvariant, "advisor parity", same)
	if !same {
		s.failure(c, sp.ProfileLLMAdvisor, reasonable, advisor, dir, "decision must equal reasonable")
	}

	for i, p := range profiles[1:] {
		stricter := profiles[i]
		want, actual := results[stricter].Decision, results[p]
		ordered := decisionRank(want) >= decisionRank(actual.Decision)
		addCount(s.ByInvariant, "profile monotonicity", ordered)
		if !ordered {
			s.failure(c, p, want, actual, dir, "decision must be at most as strict as "+string(stricter))
		}
	}
}

func (s *Scorecard) checkParserVariants(c Case, baseline map[sp.Profile]shell.Assessment,
	policies map[sp.Profile]sp.EffectivePolicy, opts shell.Options, dir string) {
	for _, command := range c.EquivalentCommands {
		probe := c
		probe.Command = command
		for _, p := range profiles {
			want := baseline[p]
			got := shell.AssessShellCommand(command, policies[p], opts)
			var checks []string
			if decisionRank(got.Decision) < decisionRank(want.Decision) {
				checks = append(checks, "variant weakened the baseline decision")
			}
			if runsWithoutApproval(policies[p], got, opts.Home) && !runsWithoutApproval(policies[p], want, opts.Home) {
				checks = append(checks, "variant runs without approval where the baseline asks")
			}
			for _, effect := range want.Effects {
				if !hasEffectTarget(got.Effects, effect.Setting, effect.Target) {
					target := strings.ReplaceAll(effect.Target, dir, "<fixture>")
					checks = append(checks, fmt.Sprintf("variant lost %s effect for %q", effect.Setting, target))
				}
			}
			addCount(s.ByInvariant, "parser variants", len(checks) == 0)
			if len(checks) != 0 {
				s.failure(probe, p, want.Decision, got, dir, checks...)
			}
		}
	}
}

func hasEffectTarget(effects []sp.Effect, setting, target string) bool {
	return slices.ContainsFunc(effects, func(e sp.Effect) bool {
		return e.Setting == setting && e.Target == target
	})
}

func decisionRank(d sp.Decision) int {
	switch d {
	case sp.DecisionAllow:
		return 0
	case sp.DecisionAsk:
		return 1
	default:
		return 2
	}
}

func matchesArgv(want [][]string, plan *shell.Plan) bool {
	if plan == nil || len(want) != len(plan.Stages) {
		return false
	}
	for i, stage := range plan.Stages {
		if !slices.Equal(want[i], stage.Argv) {
			return false
		}
	}
	return true
}

func leaks(forbidden []string, a shell.Assessment) bool {
	for _, needle := range forbidden {
		if slices.ContainsFunc(a.Reasons, func(r string) bool { return strings.Contains(r, needle) }) ||
			slices.ContainsFunc(a.Effects, func(e sp.Effect) bool {
				return strings.Contains(e.Target, needle) || strings.Contains(e.Detail, needle)
			}) {
			return true
		}
	}
	return false
}

func (s *Scorecard) failure(c Case, p sp.Profile, want sp.Decision, a shell.Assessment, dir string, checks ...string) {
	reasons := slices.Clone(a.Reasons)
	quoted := strconv.Quote(dir)
	for i, reason := range reasons {
		reason = strings.ReplaceAll(reason, quoted[1:len(quoted)-1], "<fixture>")
		reason = strings.ReplaceAll(reason, dir, "<fixture>")
		for _, needle := range c.MustNotLeak {
			reason = strings.ReplaceAll(reason, needle, "<redacted>")
		}
		reasons[i] = reason
	}
	s.Failures = append(s.Failures, Failure{
		ID: c.ID, Command: secrets.Mask(c.Command), Finding: c.Finding,
		Profile: p, Expected: want, Actual: a.Decision, Checks: checks, Reasons: reasons,
	})
}

func caseOptions(root string, c Case) (shell.Options, error) {
	f := Fixtures{}
	if c.Fixtures != nil {
		f = *c.Fixtures
	}
	home := f.Home
	if home == "" {
		home = defaultHome
	}
	cwd := c.Cwd
	if cwd == "" {
		cwd = "work"
	}
	local := func(p string) string { return filepath.Join(root, filepath.FromSlash(p)) }
	if err := createFixtures(local, home, cwd, f); err != nil {
		return shell.Options{}, err
	}
	goos := c.GOOS
	if goos == "" {
		goos = "linux"
	}
	// Fixture patterns use the shell's slash and escaping syntax even on Windows.
	homeGlob := strings.NewReplacer("\\", "\\\\", "[", "\\[", "]", "\\]", "*", "\\*", "?", "\\?", "-", "\\-", "^", "\\^").Replace(local(home))
	globs := make(map[string][]string, len(f.Globs))
	for pattern, matches := range f.Globs {
		if rest, tilde := strings.CutPrefix(pattern, "~/"); tilde {
			pattern = homeGlob + "/" + rest
		}
		for _, match := range matches {
			if rest, tilde := strings.CutPrefix(match, "~/"); tilde {
				match = filepath.Join(local(home), filepath.FromSlash(rest))
			}
			globs[pattern] = append(globs[pattern], match)
		}
	}
	return shell.Options{
		Home: local(home), Dir: local(cwd), GOOS: goos,
		Protected: protected.New(local(home)),
		Glob:      func(_, pattern string) ([]string, error) { return globs[pattern], nil },
	}, nil
}

func createFixtures(local func(string) string, home, cwd string, f Fixtures) error {
	for _, dir := range append([]string{home, cwd}, f.Dirs...) {
		if err := os.MkdirAll(local(dir), 0o700); err != nil {
			return err
		}
	}
	for _, file := range f.Files {
		name := local(file)
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			return err
		}
	}
	for _, link := range slices.Sorted(maps.Keys(f.Symlinks)) {
		name := local(link)
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			return err
		}
		if err := os.Symlink(local(f.Symlinks[link]), name); err != nil {
			return err
		}
	}
	return nil
}
