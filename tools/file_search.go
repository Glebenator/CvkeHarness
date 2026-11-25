package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/safefs"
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
// (but counts) protected paths.
func NewFileSearch(cfg ReadConfig) Tool { return &fileSearchTool{env: newReadEnv(cfg)} }

func (t *fileSearchTool) Name() string { return "file_search" }

func (t *fileSearchTool) Description() string {
	return "Search text files under a directory for a literal string or RE2 regular expression and return " +
		"matching lines as path:line: text. Bounded by depth, files visited, file size, matches and output. " +
		"Symlinks are not followed; binary, special, oversized and protected or credential files are skipped " +
		"and counted. Prefer this over shell grep/find."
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

// searchRun accumulates one search.
type searchRun struct {
	plan    searchPlan
	set     *protected.Set
	root    string
	out     strings.Builder
	keep    int
	matches int
	files   int
	scanned int64
	stopped string
	skipped map[string]int
}

func (t *fileSearchTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	plan, err := t.parse(raw)
	if err != nil {
		return Result{}, err
	}
	dir, err := t.env.fs.OpenDir(plan.root)
	if err != nil {
		return Result{}, fmt.Errorf("file_search refused: %w", err)
	}
	s := &searchRun{plan: plan, set: &t.env.set, root: dir.RealPath(), keep: t.env.outputBytes + maskSlack, skipped: map[string]int{}}
	s.walk(ctx, dir, "", 0)
	dir.Close()
	header := fmt.Sprintf("search %s for %q\n", s.root, plan.re.String())
	return finish(header, s.out.String()+s.summary(), s.stopped != "", false, t.env.outputBytes), nil
}

func (s *searchRun) stop(reason string) {
	if s.stopped == "" {
		s.stopped = reason
	}
}

// walk searches dir (rel is its path below the root) depth-first in name
// order. Children are opened through dir, so a symlink is never followed and
// safefs applies the deny list to every directory and file.
func (s *searchRun) walk(ctx context.Context, dir *safefs.Dir, rel string, depth int) {
	entries, err := dir.ReadDir(searchMaxDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		s.skipped["unreadable"]++
		return
	}
	if len(entries) > searchMaxDirEntries {
		s.skipped["beyond per-directory entry cap"] += len(entries) - searchMaxDirEntries
		entries = entries[:searchMaxDirEntries]
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if s.stopped != "" {
			return
		}
		if ctx.Err() != nil {
			s.stop("cancelled")
			return
		}
		name := entry.Name()
		childRel := path.Join(rel, name)
		// Count protected entries by name before touching them; safefs
		// re-checks by real path and identity when a child is opened.
		if _, denied := s.set.Denied(dir.ChildPath(name)); denied {
			s.skipped["protected"]++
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
			s.walk(ctx, child, childRel, depth+1)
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
}

func (s *searchRun) countError(err error) {
	switch {
	case errors.Is(err, safefs.ErrProtected):
		s.skipped["protected"]++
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
		s.stop(fmt.Sprintf("visited %d files", searchMaxFiles))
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
	data, err := io.ReadAll(io.LimitReader(f, searchMaxFileBytes))
	if err != nil {
		s.skipped["unreadable"]++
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
	for n, line := range bytes.Split(data, []byte("\n")) {
		if !s.plan.re.Match(line) {
			continue
		}
		text := string(bytes.TrimRight(line, "\r"))
		if len(text) > searchMaxLineBytes {
			text = strings.ToValidUTF8(text[:searchMaxLineBytes], "") + "…"
		}
		fmt.Fprintf(&s.out, "%s:%d: %s\n", rel, n+1, text)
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
	return b.String()
}
