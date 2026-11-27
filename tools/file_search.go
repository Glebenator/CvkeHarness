package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/shell"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// Search caps. The model may lower max_depth and max_matches; the rest are
// fixed so a search is bounded however it is called.
const (
	searchMaxFiles      = 5000
	searchMaxDepth      = 16
	searchDefaultDepth  = 8
	searchMaxFileBytes  = 1 << 20
	searchMaxScanBytes  = 64 << 20
	searchMaxMatches    = 1000
	searchDefaultMatch  = 100
	searchMaxDirEntries = 10000
	searchMaxLineBytes  = 240
	searchMaxPattern    = 512
)

// searchMaxEntries is the invocation-wide budget of directory entries a
// search may visit: every file, directory, skipped and unreadable entry is
// charged, so a wide tree with no matching files still ends. A variable so
// tests can lower it.
var searchMaxEntries = 50000

// protectedNote is printed by every search, whatever it met, so the output
// never reveals whether a directory holds protected entries.
const protectedNote = "protected and credential paths, shell startup files and .git internals are never searched"

type fileSearchArgs struct {
	Root            string `json:"root"`
	Pattern         string `json:"pattern"`
	Regex           bool   `json:"regex,omitempty"`
	CaseInsensitive bool   `json:"case_insensitive,omitempty"`
	Glob            string `json:"glob,omitempty"`
	MaxDepth        *int   `json:"max_depth,omitempty"`
	MaxMatches      int    `json:"max_matches,omitempty"`
}

type fileSearchTool struct{ env *readEnv }

// NewFileSearch returns the file_search tool: an in-process, bounded literal
// or RE2 search under a root that never follows symlinks and silently skips
// protected paths (without counting them). It fails when no valid home
// directory (and so no complete deny list) is available.
func NewFileSearch(cfg ReadConfig) (Tool, error) {
	env, err := newReadEnv(cfg)
	if err != nil {
		return nil, err
	}
	return &fileSearchTool{env: env}, nil
}

func (*fileSearchTool) LocalReadOnly() bool { return true }

func (t *fileSearchTool) Name() string { return "file_search" }

func (t *fileSearchTool) Description() string {
	return "Search text files under a directory for a literal string or RE2 regular expression and return " +
		"matching lines as path:line: text. Bounded by depth, entries visited, file size, matches, time and " +
		"output. Symlinks are not followed; binary, special, oversized and kernel pseudo-files (/proc, /sys) " +
		"are skipped and counted; protected and credential paths, shell startup files and .git internals are " +
		"skipped silently. Matching runs on the " +
		"secret-masked text. Prefer this over shell grep/find."
}

func (t *fileSearchTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["root","pattern"],"properties":{` +
		`"root":{"type":"string","description":"Directory to search: absolute, ~/path, or relative to the working directory."},` +
		`"pattern":{"type":"string","minLength":1,"maxLength":512,"description":"Literal text, or an RE2 regular expression when regex is true."},` +
		`"regex":{"type":"boolean"},` +
		`"case_insensitive":{"type":"boolean"},` +
		`"glob":{"type":"string","description":"Only search files whose base name matches this glob, e.g. *.conf."},` +
		`"max_depth":{"type":"integer","minimum":0,"maximum":16,"description":"Directory levels below root to descend (default 8)."},` +
		`"max_matches":{"type":"integer","minimum":1,"maximum":1000,"description":"Stop after this many matching lines (default 100)."}}}`)
}

type searchPlan struct {
	root       string
	re         *regexp.Regexp
	glob       string
	maxDepth   int
	maxMatches int
}

func (t *fileSearchTool) parse(raw json.RawMessage) (searchPlan, error) {
	var a fileSearchArgs
	if err := decodeReadArgs(raw, &a); err != nil {
		return searchPlan{}, err
	}
	root, err := t.env.absPath(a.Root)
	if err != nil {
		return searchPlan{}, err
	}
	switch {
	case a.Pattern == "":
		return searchPlan{}, errors.New("pattern is required")
	case len(a.Pattern) > searchMaxPattern:
		return searchPlan{}, fmt.Errorf("pattern longer than %d bytes", searchMaxPattern)
	case a.MaxDepth != nil && (*a.MaxDepth < 0 || *a.MaxDepth > searchMaxDepth):
		return searchPlan{}, fmt.Errorf("max_depth must be 0..%d", searchMaxDepth)
	case a.MaxMatches < 0 || a.MaxMatches > searchMaxMatches:
		return searchPlan{}, fmt.Errorf("max_matches must be 1..%d", searchMaxMatches)
	}
	if a.Glob != "" {
		if strings.ContainsAny(a.Glob, `/\`) {
			return searchPlan{}, errors.New("glob matches base names and must not contain a separator")
		}
		if _, err := path.Match(a.Glob, ""); err != nil {
			return searchPlan{}, fmt.Errorf("invalid glob: %w", err)
		}
	}
	expr := a.Pattern
	if !a.Regex {
		expr = regexp.QuoteMeta(expr)
	}
	if a.CaseInsensitive {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return searchPlan{}, fmt.Errorf("invalid regex: %w", err)
	}
	plan := searchPlan{root: root, re: re, glob: a.Glob, maxDepth: searchDefaultDepth, maxMatches: searchDefaultMatch}
	if a.MaxDepth != nil {
		plan.maxDepth = *a.MaxDepth
	}
	if a.MaxMatches > 0 {
		plan.maxMatches = a.MaxMatches
	}
	return plan, nil
}

func (t *fileSearchTool) Effects(raw json.RawMessage) ([]securitypolicy.Effect, error) {
	plan, err := t.parse(raw)
	if err != nil {
		return nil, err
	}
	return t.env.readEffects("search files", plan.root), nil
}

// Precheck refuses a lexically protected search root before any approval
// is sought (see Prechecker).
func (t *fileSearchTool) Precheck(raw json.RawMessage) error {
	if err := t.env.ready(); err != nil {
		return err
	}
	plan, err := t.parse(raw)
	if err != nil {
		return err
	}
	return t.env.refuseProtected(t.Name(), plan.root)
}

// searchRun accumulates one search.
type searchRun struct {
	ctx     context.Context
	plan    searchPlan
	set     *protected.Set
	root    string
	out     strings.Builder
	keep    int
	matches int
	files   int
	entries int
	scanned int64
	budget  time.Duration
	stopped string
	skipped map[string]int
	// taint is the label of the first file whose matched lines are shown
	// and that the shared taint rule marks.
	taint   string
	tainter *shell.PathTainter
	env     *readEnv
}

func (t *fileSearchTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	return t.env.seal(t.run(ctx, raw))
}

func (t *fileSearchTool) run(ctx context.Context, raw json.RawMessage) (Result, error) {
	if err := t.Precheck(raw); err != nil {
		return Result{}, err
	}
	plan, _ := t.parse(raw)
	dir, err := t.env.fs.OpenDir(plan.root)
	if err != nil {
		return Result{}, t.env.openError(t.Name(), plan.root, err)
	}
	if err := t.env.refuseResolved(t.Name(), plan.root, dir.RealPath()); err != nil {
		dir.Close()
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, t.env.timeout)
	defer cancel()
	s := &searchRun{ctx: ctx, plan: plan, set: &t.env.set, root: dir.RealPath(), keep: t.env.outputBytes + maskSlack,
		budget: t.env.timeout, skipped: map[string]int{}, tainter: t.env.pathTainter(), env: t.env}
	s.walk(dir, "", 0)
	dir.Close()
	header := fmt.Sprintf("search %s for %q\n", s.root, plan.re.String())
	res := finish(header, s.out.String()+s.summary(), s.stopped != "", false, t.env.outputBytes)
	res.Taint = s.taint
	return res, nil
}

func (s *searchRun) stop(reason string) {
	if s.stopped == "" {
		s.stopped = reason
	}
}

// charge counts one visited entry against the invocation-wide budgets
// (entries and wall clock) and reports whether the walk may go on.
func (s *searchRun) charge() bool {
	if s.stopped != "" {
		return false
	}
	if err := s.ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			s.stop(fmt.Sprintf("reached the time budget (%s)", s.budget))
		} else {
			s.stop("canceled")
		}
		return false
	}
	if s.entries >= searchMaxEntries {
		s.stop(fmt.Sprintf("visited %d entries", searchMaxEntries))
		return false
	}
	s.entries++
	return true
}

// walk searches dir (rel is its path below the root) depth-first in name
// order. Children are opened through dir, so a symlink is never followed and
// safefs applies the deny list to every directory and file.
func (s *searchRun) walk(dir *safefs.Dir, rel string, depth int) {
	if !s.charge() {
		return
	}
	limit := min(searchMaxDirEntries, searchMaxEntries-s.entries)
	entries, err := dir.ReadDir(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		s.skipped["unreadable"]++
		return
	}
	more := len(entries) > limit
	if more {
		if limit == searchMaxDirEntries {
			s.skipped["beyond per-directory entry cap"] += len(entries) - limit
		}
		entries = entries[:limit]
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if !s.charge() {
			return
		}
		name := entry.Name()
		childRel := path.Join(rel, name)
		// Skip protected entries by name before touching them, without a
		// trace in the output; safefs re-checks by real path, handle path
		// and identity when a child is opened.
		if _, denied := s.env.denied(dir.ChildPath(name)); denied {
			continue
		}
		switch typ := entry.Type(); {
		case typ&fs.ModeSymlink != 0:
			s.skipped["symlink"]++
		case typ.IsDir():
			if depth >= s.plan.maxDepth {
				s.skipped["below max_depth"]++
				continue
			}
			child, err := dir.OpenDir(name)
			if err != nil {
				s.countError(err)
				continue
			}
			s.walk(child, childRel, depth+1)
			child.Close()
		case !typ.IsRegular():
			s.skipped["special file"]++
		default:
			if s.plan.glob != "" {
				if ok, _ := path.Match(s.plan.glob, name); !ok {
					continue
				}
			}
			s.searchFile(dir, name, childRel)
		}
	}
	if more && limit < searchMaxDirEntries {
		// The directory had more entries than the budget left.
		s.stop(fmt.Sprintf("visited %d entries", searchMaxEntries))
	}
}

func (s *searchRun) countError(err error) {
	switch {
	case errors.Is(err, safefs.ErrProtected):
		// Silent: see protectedNote.
	case errors.Is(err, safefs.ErrPseudoFS):
		s.skipped["kernel pseudo-filesystem"]++
	case errors.Is(err, safefs.ErrSymlink):
		s.skipped["symlink"]++
	case errors.Is(err, safefs.ErrNotRegular):
		s.skipped["special file"]++
	case errors.Is(err, safefs.ErrHardLink):
		s.skipped["hard-linked"]++
	default:
		s.skipped["unreadable"]++
	}
}

func (s *searchRun) searchFile(dir *safefs.Dir, name, rel string) {
	if s.files >= searchMaxFiles {
		s.stop(fmt.Sprintf("searched %d files", searchMaxFiles))
		return
	}
	if s.scanned >= searchMaxScanBytes {
		s.stop(fmt.Sprintf("scanned %d MiB", searchMaxScanBytes>>20))
		return
	}
	f, err := dir.OpenFile(name)
	if err != nil {
		s.countError(err)
		return
	}
	defer f.Close()
	s.files++
	info, err := f.Stat()
	if err != nil {
		s.skipped["unreadable"]++
		return
	}
	if info.Size() > searchMaxFileBytes {
		s.skipped["larger than 1 MiB"]++
		return
	}
	data, err := readWithContext(s.ctx, f.File, func(r ctxReader) ([]byte, error) {
		return io.ReadAll(io.LimitReader(r, searchMaxFileBytes))
	})
	if err != nil {
		if s.ctx.Err() == nil {
			s.skipped["unreadable"]++
		}
		return
	}
	s.scanned += int64(len(data))
	sample := data
	if len(sample) > binarySample {
		sample = sample[:binarySample]
	}
	if looksBinary(sample) {
		s.skipped["binary"]++
		return
	}
	raw := strings.Split(string(data), "\n")
	// Cheap pre-filter on the raw text; the matches that count are found on
	// the masked text, so a pattern cannot probe a secret's characters.
	hit := false
	for _, line := range raw {
		if s.plan.re.MatchString(line) {
			hit = true
			break
		}
	}
	if !hit {
		return
	}
	for n, line := range maskLines(raw) {
		if !s.plan.re.MatchString(line) {
			continue
		}
		text := strings.TrimRight(line, "\r")
		if len(text) > searchMaxLineBytes {
			text = strings.ToValidUTF8(text[:searchMaxLineBytes], "") + "…"
		}
		fmt.Fprintf(&s.out, "%s:%d: %s\n", rel, n+1, text)
		if s.taint == "" {
			s.taint = taintLabel(s.tainter, "file_search", f.RealPath(), filepath.Join(s.plan.root, filepath.FromSlash(rel)))
		}
		s.matches++
		if s.matches >= s.plan.maxMatches {
			s.stop(fmt.Sprintf("reached max_matches %d", s.plan.maxMatches))
			return
		}
		if s.out.Len() > s.keep {
			s.stop("reached the output cap")
			return
		}
	}
}

func (s *searchRun) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d matches in %d files searched", s.matches, s.files)
	if s.stopped != "" {
		fmt.Fprintf(&b, "; stopped early: %s", s.stopped)
	}
	b.WriteString("\n")
	reasons := make([]string, 0, len(s.skipped))
	for reason := range s.skipped {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	for _, reason := range reasons {
		fmt.Fprintf(&b, "%d paths skipped (%s)\n", s.skipped[reason], reason)
	}
	b.WriteString(protectedNote + "\n")
	return b.String()
}
