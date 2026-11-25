package shell

import (
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxExpandedArgs = 2048

type decodedWord struct {
	text, pattern string
	tilde         bool
}

// decodeWord admits literal AST nodes only. Escaping is decoded within
// literal nodes, and quote provenance is kept for glob metacharacters.
func decodeWord(w *syntax.Word) (decodedWord, bool) {
	if w == nil {
		return decodedWord{}, false
	}
	copyWord := *w
	if syntax.SplitBraces(&copyWord) {
		return decodedWord{}, false
	}
	var text, pattern strings.Builder
	tilde, active := false, false
	for i, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			tilde = tilde || (i == 0 && (strings.HasPrefix(p.Value, "~") &&
				(p.Value != "~" || len(w.Parts) == 1)))
			for j := 0; j < len(p.Value); j++ {
				c := p.Value[j]
				if c == '\\' && j+1 < len(p.Value) {
					j++
					c = p.Value[j]
					pattern.WriteString(quoteGlob(string([]byte{c})))
				} else {
					active = active || c == '*' || c == '?' || c == '['
					pattern.WriteByte(c)
				}
				text.WriteByte(c)
			}
		case *syntax.SglQuoted:
			if p.Dollar {
				return decodedWord{}, false
			}
			text.WriteString(p.Value)
			pattern.WriteString(quoteGlob(p.Value))
		case *syntax.DblQuoted:
			if p.Dollar {
				return decodedWord{}, false
			}
			for _, piece := range p.Parts {
				lit, ok := piece.(*syntax.Lit)
				if !ok {
					return decodedWord{}, false
				}
				s := lit.Value
				for j := 0; j < len(s); j++ {
					if s[j] == '\\' && j+1 < len(s) && strings.ContainsRune("\\`$\"", rune(s[j+1])) {
						j++
					}
					text.WriteByte(s[j])
					pattern.WriteString(quoteGlob(s[j : j+1]))
				}
			}
		default:
			return decodedWord{}, false
		}
	}
	var pat string
	if active {
		pat = pattern.String()
	}
	return decodedWord{text: text.String(), pattern: pat, tilde: tilde}, true
}

// Use path.Match's pattern syntax, including on Windows where shell input
// still uses slash separators and backslash escapes.
var globQuoter = strings.NewReplacer("\\", "\\\\", "[", "\\[", "]", "\\]", "*", "\\*", "?", "\\?", "-", "\\-", "^", "\\^")

func quoteGlob(s string) string { return globQuoter.Replace(s) }

var errGlobLimit = errors.New("glob work limit exceeded")

// glob bounds directory reads and matches. A wildcard component cannot
// match leading dots implicitly. No match leaves the original operand intact.
func glob(dir, pattern string) ([]string, error) {
	volume := filepath.VolumeName(pattern)
	tail := strings.TrimPrefix(pattern, volume)
	root := ""
	if strings.HasPrefix(tail, "/") {
		root = volume + "/"
		tail = strings.TrimPrefix(tail, "/")
	}
	parts := strings.Split(tail, "/")
	if len(parts) > 64 || strings.Contains(pattern, "//") {
		return nil, errGlobLimit
	}
	budget := 32768
	var matches []string
	err := walkGlob(dir, root, parts, &budget, &matches)
	return matches, err
}

func walkGlob(dir, prefix string, parts []string, budget *int, matches *[]string) error {
	if *budget <= 0 || len(*matches) >= maxExpandedArgs {
		return errGlobLimit
	}
	*budget--
	if len(parts) == 0 {
		name := absoluteGlobPath(dir, prefix)
		if _, err := os.Lstat(name); err == nil {
			*matches = append(*matches, prefix)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	p := parts[0]
	if !strings.ContainsAny(p, "*?[") {
		return walkGlob(dir, joinGlob(prefix, unquoteGlob(p)), parts[1:], budget, matches)
	}
	if _, err := path.Match(p, ""); err != nil {
		return err
	}
	f, err := openGlobDir(absoluteGlobPath(dir, prefix))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	for {
		entries, err := f.ReadDir(128)
		for _, entry := range entries {
			*budget--
			if *budget <= 0 {
				return errGlobLimit
			}
			n := entry.Name()
			if strings.HasPrefix(n, ".") && !strings.HasPrefix(p, ".") {
				continue
			}
			match, matchErr := path.Match(p, n)
			if matchErr != nil {
				// A malformed bracket expression is an ambiguous operand.
				return matchErr
			}
			if match {
				if len(parts) > 1 && !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
					continue
				}
				if err := walkGlob(dir, joinGlob(prefix, n), parts[1:], budget, matches); err != nil {
					return err
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func absoluteGlobPath(dir, name string) string {
	if name == "" {
		return dir
	}
	if filepath.IsAbs(name) {
		return name
	}
	return dir + string(filepath.Separator) + name
}

func unquoteGlob(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func joinGlob(prefix, name string) string {
	if prefix == "" || strings.HasSuffix(prefix, "/") {
		return prefix + name
	}
	return prefix + "/" + name
}
