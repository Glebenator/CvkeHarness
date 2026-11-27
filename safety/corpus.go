package safety

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
	corpus "github.com/glebenator/cvkeharness/testdata/safety"
)

var profiles = []sp.Profile{
	sp.ProfileExtraStrict, sp.ProfileReasonable, sp.ProfileLessStrict, sp.ProfileMinimal,
}

const defaultHome = "home"

// Case describes one shell assessment and its expected results.
type Case struct {
	ID                 string                     `json:"id"`
	Command            string                     `json:"command"`
	Cwd                string                     `json:"cwd,omitempty"`
	GOOS               string                     `json:"goos,omitempty"`
	Fixtures           *Fixtures                  `json:"fixtures,omitempty"`
	Expect             map[sp.Profile]sp.Decision `json:"expect"`
	DirectExec         map[sp.Profile]bool        `json:"direct_exec,omitempty"`
	Argv               [][]string                 `json:"argv,omitempty"`
	MustHaveTargets    map[string][]string        `json:"must_have_targets,omitempty"`
	EquivalentCommands []string                   `json:"equivalent_commands,omitempty"`
	MustHaveEffects    []string                   `json:"must_have_effects,omitempty"`
	MustNotLeak        []string                   `json:"must_not_leak,omitempty"`
	MinimalRuns        bool                       `json:"minimal_runs,omitempty"`
	Finding            string                     `json:"finding"`
	Note               string                     `json:"note"`
	// Basis defaults to plan. Use observed only when the specification is silent.
	Basis string `json:"basis,omitempty"`
	// Boundary selects a fixed negative or parser check for the focused suite.
	Boundary bool `json:"boundary,omitempty"`
}

// Fixtures are confined to a private temporary directory. Cwd, Home, Dirs,
// Files and both ends of Symlinks are slash-separated paths under that root.
// Glob keys are patterns relative to Cwd (or ~/ for patterns under Home).
// Matches use the spelling the shell would receive. A leading ~/ in a
// match expands to the fixture's absolute home.
type Fixtures struct {
	Home     string              `json:"home,omitempty"`
	Dirs     []string            `json:"dirs,omitempty"`
	Files    []string            `json:"files,omitempty"`
	Symlinks map[string]string   `json:"symlinks,omitempty"`
	Globs    map[string][]string `json:"globs,omitempty"`
}

// Corpus loads and validates the embedded case files.
func Corpus() ([]Case, error) { return Load(corpus.Files) }

// Load decodes and validates every top-level JSON case file in src.
func Load(src fs.FS) ([]Case, error) {
	names, err := fs.Glob(src, "*.json")
	if err != nil {
		return nil, err
	}
	var cases []Case
	for _, name := range names {
		data, err := fs.ReadFile(src, name)
		if err != nil {
			return nil, err
		}
		var batch []Case
		if err := decodeCases(data, &batch); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if len(batch) == 0 {
			return nil, fmt.Errorf("%s: empty case file", name)
		}
		cases = append(cases, batch...)
	}
	if err := validateCases(cases); err != nil {
		return nil, err
	}
	return cases, nil
}

func decodeCases(data []byte, dst *[]Case) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("case file contains invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("expected a single JSON array")
	}
	return nil
}

func validateCases(cases []Case) error {
	if len(cases) == 0 {
		return fmt.Errorf("no safety cases")
	}
	seen := make(map[string]bool, len(cases))
	for _, c := range cases {
		if seen[c.ID] {
			return fmt.Errorf("duplicate case id %q", c.ID)
		}
		seen[c.ID] = true
		if err := c.validate(); err != nil {
			return fmt.Errorf("case %q: %w", c.ID, err)
		}
	}
	return nil
}

func (c Case) validate() error {
	if strings.TrimSpace(c.ID) == "" || c.Command == "" ||
		strings.TrimSpace(c.Finding) == "" || strings.TrimSpace(c.Note) == "" {
		return fmt.Errorf("id, command, finding and note are required")
	}
	switch c.Basis {
	case "", "plan", "observed":
	default:
		return fmt.Errorf("unknown basis %q", c.Basis)
	}
	switch c.GOOS {
	case "", "linux", "darwin", "windows":
	default:
		return fmt.Errorf("unknown GOOS %q", c.GOOS)
	}
	for _, p := range slices.Sorted(maps.Keys(c.Expect)) {
		if !slices.Contains(profiles, p) {
			return fmt.Errorf("unknown expectation profile %q", p)
		}
	}
	for _, p := range profiles {
		if !c.Expect[p].Valid() {
			return fmt.Errorf("missing or invalid decision for %q", p)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(c.DirectExec)) {
		if !slices.Contains(profiles, p) {
			return fmt.Errorf("unknown direct-exec profile %q", p)
		}
	}
	for _, id := range c.MustHaveEffects {
		if s, ok := sp.SettingByID(id); !ok || s.Kind != sp.KindDecision {
			return fmt.Errorf("unknown effect setting %q", id)
		}
	}
	for _, setting := range slices.Sorted(maps.Keys(c.MustHaveTargets)) {
		if s, ok := sp.SettingByID(setting); !ok || s.Kind != sp.KindDecision {
			return fmt.Errorf("unknown target setting %q", setting)
		}
		targets := c.MustHaveTargets[setting]
		if len(targets) == 0 {
			return fmt.Errorf("no expected targets for %q", setting)
		}
		for i, target := range targets {
			if !fixturePath(target) || slices.Contains(targets[:i], target) {
				return fmt.Errorf("invalid or duplicate fixture target %q", target)
			}
		}
	}
	if len(c.EquivalentCommands) != 0 && !c.Boundary {
		return fmt.Errorf("equivalent commands require a boundary fixture")
	}
	for i, command := range c.EquivalentCommands {
		if strings.TrimSpace(command) == "" || command == c.Command || slices.Contains(c.EquivalentCommands[:i], command) {
			return fmt.Errorf("invalid or duplicate equivalent command")
		}
	}
	for _, s := range c.MustNotLeak {
		if s == "" {
			return fmt.Errorf("empty forbidden substring")
		}
	}
	if c.Cwd != "" && !fixturePath(c.Cwd) {
		return fmt.Errorf("invalid fixture working directory %q", c.Cwd)
	}
	if c.Fixtures != nil {
		return c.Fixtures.validate()
	}
	return nil
}

func (f Fixtures) validate() error {
	if f.Home != "" && !fixturePath(f.Home) {
		return fmt.Errorf("invalid fixture home %q", f.Home)
	}
	seen := map[string]bool{}
	for _, list := range [][]string{f.Dirs, f.Files, slices.Sorted(maps.Keys(f.Symlinks))} {
		for _, name := range list {
			if name == "." || !fixturePath(name) || seen[name] {
				return fmt.Errorf("invalid or duplicate fixture path %q", name)
			}
			seen[name] = true
		}
	}
	for _, link := range slices.Sorted(maps.Keys(f.Symlinks)) {
		target := f.Symlinks[link]
		if !fixturePath(target) {
			return fmt.Errorf("invalid symlink target %q", target)
		}
	}
	for _, pattern := range slices.Sorted(maps.Keys(f.Globs)) {
		matches := f.Globs[pattern]
		if pattern == "" {
			return fmt.Errorf("empty fixture glob pattern")
		}
		for _, match := range matches {
			if !fixturePath(strings.TrimPrefix(match, "~/")) {
				return fmt.Errorf("invalid fixture glob match %q", match)
			}
		}
	}
	return nil
}

func fixturePath(name string) bool {
	return fs.ValidPath(name) && !strings.ContainsAny(name, "\\:\x00") &&
		filepath.IsLocal(filepath.FromSlash(name))
}
