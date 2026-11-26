package shell

import (
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

const maxExpandedArgs = 2048

// maxBraceWords bounds the Bash brace expansion of one word.
const maxBraceWords = 64

// dynMark stands for a part of a word that is only known at run time:
// parameter, command and arithmetic expansion, process substitution,
// extended globs. It cannot occur in decoded literal text, because
// displayable rejects NUL in commands. Path inspection reads it as "*", so a
// static prefix still decides (cat ~/.ssh/$KEY, dd of=/dev/$DISK), and a
// word containing it is never executed directly.
const dynMark = "\x00"

type decodedWord struct {
	text, pattern string
	tilde         bool
	// dynamic marks a word that is not exact literal text: it holds dynMark,
	// an assumed variable value ($HOME, a prefix assignment) or ANSI-C
	// quoting. Its text is for effect inspection only.
	dynamic bool
}

// decodeWord decodes literal AST nodes exactly; escaping is decoded within
// literal nodes, and quote provenance is kept for glob metacharacters.
// Every other part becomes dynMark, except a plain $NAME or ${NAME} the
// analyzer can assume a value for (see analyzer.lookup). Brace syntax is
// left as literal text, which is how a POSIX sh reads it; braceWords
// supplies the Bash reading.
func (a *analyzer) decodeWord(w *syntax.Word) decodedWord {
	if w == nil {
		return decodedWord{text: dynMark, dynamic: true}
	}
	var d decodedWord
	var text, pattern strings.Builder
	active := false
	dynamic := func(v string) {
		d.dynamic = true
		text.WriteString(v)
		pattern.WriteString(quoteGlob(v))
	}
	for i, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			d.tilde = d.tilde || (i == 0 && (strings.HasPrefix(p.Value, "~") &&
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
				dynamic(ansiC(p.Value))
				continue
			}
			text.WriteString(p.Value)
			pattern.WriteString(quoteGlob(p.Value))
		case *syntax.DblQuoted:
			d.dynamic = d.dynamic || p.Dollar
			for _, piece := range p.Parts {
				lit, ok := piece.(*syntax.Lit)
				if !ok {
					dynamic(a.dynamicPart(piece))
					continue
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
			dynamic(a.dynamicPart(part))
		}
	}
	d.text = text.String()
	if active && !d.dynamic {
		d.pattern = pattern.String()
	}
	return d
}

func (a *analyzer) dynamicPart(p syntax.WordPart) string {
	if pe, ok := p.(*syntax.ParamExp); ok && simpleParam(pe) {
		if v, ok := a.lookup(pe.Param.Value); ok {
			return v
		}
	}
	return dynMark
}

func simpleParam(pe *syntax.ParamExp) bool {
	return pe.Param != nil && pe.Flags == nil && !pe.Excl && !pe.Length && !pe.Width && !pe.IsSet &&
		pe.NestedParam == nil && pe.Index == nil && len(pe.Modifiers) == 0 && pe.Slice == nil &&
		pe.Repl == nil && pe.Names == 0 && pe.Exp == nil
}

// lookup returns the value the analyzer assumes for a variable: a prefix or
// env assignment in scope, the operator's home for HOME and the working
// directory for PWD. Anything else is unknown.
func (a *analyzer) lookup(name string) (string, bool) {
	if v, ok := a.vars[name]; ok {
		return v, true
	}
	switch name {
	case "HOME":
		return a.opts.Home, a.opts.Home != ""
	case "PWD":
		return a.opts.Dir, a.opts.Dir != ""
	}
	return "", false
}

// heredocText decodes a here-document body. Expansions become dynMark.
func (a *analyzer) heredocText(w *syntax.Word) (string, bool) {
	var b strings.Builder
	dynamic := false
	for _, part := range w.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok {
			b.WriteString(a.dynamicPart(part))
			dynamic = true
			continue
		}
		b.WriteString(lit.Value)
	}
	return b.String(), dynamic
}

// ansiC decodes Bash $'...' escapes. Unknown escapes are kept as written.
func ansiC(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch c := s[i]; c {
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'e', 'E':
			b.WriteByte(0x1b)
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case '\\', '\'', '"', '?':
			b.WriteByte(c)
		case 'x', 'u', 'U', '0', '1', '2', '3', '4', '5', '6', '7':
			base, width, start := 16, map[byte]int{'x': 2, 'u': 4, 'U': 8}[c], i+1
			if c >= '0' && c <= '7' {
				base, width, start = 8, 3, i
			}
			end := start
			for end < len(s) && end-start < width && strings.IndexByte("0123456789abcdefABCDEF"[:base+max(0, base-10)], s[end]) >= 0 {
				end++
			}
			n, err := strconv.ParseUint(s[start:end], base, 32)
			if err != nil || end == start {
				b.WriteByte('\\')
				b.WriteByte(c)
				continue
			}
			if c == 'u' || c == 'U' {
				b.WriteRune(rune(n))
			} else {
				b.WriteByte(byte(n))
			}
			i = end - 1
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	if out := b.String(); utf8.ValidString(out) {
		return out
	}
	return strings.ToValidUTF8(b.String(), "?")
}

// braceWords returns the Bash brace expansions of w. braced reports whether
// w has brace syntax at all; alts is nil when expanding it would exceed
// maxBraceWords or a sequence is malformed.
func braceWords(w *syntax.Word) (alts []*syntax.Word, braced bool) {
	c := *w
	if !syntax.SplitBraces(&c) {
		return nil, false
	}
	lists, ok := expandBraces(c.Parts)
	if !ok {
		return nil, true
	}
	for _, parts := range lists {
		alts = append(alts, &syntax.Word{Parts: parts})
	}
	return alts, true
}

func expandBraces(parts []syntax.WordPart) ([][]syntax.WordPart, bool) {
	out := [][]syntax.WordPart{nil}
	for _, part := range parts {
		br, ok := part.(*syntax.BraceExp)
		if !ok {
			for i := range out {
				out[i] = append(slices.Clip(out[i]), part)
			}
			continue
		}
		var choices [][]syntax.WordPart
		if br.Sequence {
			seq, ok := braceSequence(br)
			if !ok {
				return nil, false
			}
			for _, s := range seq {
				choices = append(choices, []syntax.WordPart{&syntax.Lit{Value: s}})
			}
		} else {
			for _, elem := range br.Elems {
				sub, ok := expandBraces(elem.Parts)
				if !ok {
					return nil, false
				}
				choices = append(choices, sub...)
			}
		}
		if len(out)*len(choices) > maxBraceWords {
			return nil, false
		}
		var next [][]syntax.WordPart
		for _, prefix := range out {
			for _, choice := range choices {
				next = append(next, append(slices.Clip(prefix), choice...))
			}
		}
		out = next
	}
	return out, true
}

// braceSequence expands {x..y[..step]} over integers (with Bash's zero
// padding) or single ASCII letters.
func braceSequence(br *syntax.BraceExp) ([]string, bool) {
	if len(br.Elems) < 2 || len(br.Elems) > 3 {
		return nil, false
	}
	lits := make([]string, len(br.Elems))
	for i, e := range br.Elems {
		lits[i] = e.Lit()
	}
	step := int64(1)
	if len(lits) == 3 {
		s, err := strconv.ParseInt(lits[2], 10, 64)
		if err != nil || s == 0 {
			return nil, false
		}
		step = max(s, -s)
	}
	from, errFrom := strconv.ParseInt(lits[0], 10, 64)
	to, errTo := strconv.ParseInt(lits[1], 10, 64)
	letters := errFrom != nil || errTo != nil
	if letters {
		if len(lits[0]) != 1 || len(lits[1]) != 1 {
			return nil, false
		}
		from, to = int64(lits[0][0]), int64(lits[1][0])
	}
	count := (max(from, to)-min(from, to))/step + 1
	if count > maxBraceWords {
		return nil, false
	}
	width := 0
	for _, l := range lits[:2] {
		if !letters && len(strings.TrimLeft(l, "-")) > 1 && strings.HasPrefix(strings.TrimLeft(l, "-"), "0") {
			width = max(width, len(l))
		}
	}
	if from > to {
		step = -step
	}
	var out []string
	for i, v := int64(0), from; i < count; i, v = i+1, v+step {
		switch {
		case letters:
			out = append(out, string(rune(v)))
		case width > 0:
			s := strconv.FormatInt(max(v, -v), 10)
			pad := width - len(s)
			if v < 0 {
				pad--
			}
			s = strings.Repeat("0", max(pad, 0)) + s
			if v < 0 {
				s = "-" + s
			}
			out = append(out, s)
		default:
			out = append(out, strconv.FormatInt(v, 10))
		}
	}
	return out, true
}

// Use path.Match's pattern syntax, including on Windows where shell input
// still uses slash separators and backslash escapes.
var globQuoter = strings.NewReplacer("\\", "\\\\", "[", "\\[", "]", "\\]", "*", "\\*", "?", "\\?", "-", "\\-", "^", "\\^")

func quoteGlob(s string) string { return globQuoter.Replace(s) }

var (
	errGlobLimit     = errors.New("glob work limit exceeded")
	errProtectedGlob = errors.New("glob would enumerate a protected path")
)

// glob is globChecked without a deny list.
func glob(dir, pattern string) ([]string, error) { return globChecked(dir, pattern, nil) }

// globChecked bounds directory reads and matches. A wildcard component
// cannot match leading dots implicitly. No match leaves the original operand
// intact. denied is asked, with the absolute path, before any directory is
// opened and before any match is stat'ed; a true answer fails the whole
// expansion with errProtectedGlob, so no name inside a protected directory
// is ever read into the harness.
func globChecked(dir, pattern string, denied func(string) bool) ([]string, error) {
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
	if denied == nil {
		denied = func(string) bool { return false }
	}
	w := globWalk{dir: dir, denied: denied, budget: 32768}
	err := w.walk(root, parts)
	return w.matches, err
}

type globWalk struct {
	dir     string
	denied  func(string) bool
	budget  int
	matches []string
}

func (w *globWalk) walk(prefix string, parts []string) error {
	if w.budget <= 0 || len(w.matches) >= maxExpandedArgs {
		return errGlobLimit
	}
	w.budget--
	if len(parts) == 0 {
		name := absoluteGlobPath(w.dir, prefix)
		if w.denied(name) {
			return errProtectedGlob
		}
		if _, err := os.Lstat(name); err == nil {
			w.matches = append(w.matches, prefix)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	p := parts[0]
	if !globMeta(p) {
		return w.walk(joinGlob(prefix, unquoteGlob(p)), parts[1:])
	}
	if _, err := path.Match(p, ""); err != nil {
		return err
	}
	name := absoluteGlobPath(w.dir, prefix)
	if w.denied(name) {
		return errProtectedGlob
	}
	f, err := openGlobDir(name)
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
			w.budget--
			if w.budget <= 0 {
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
				if err := w.walk(joinGlob(prefix, n), parts[1:]); err != nil {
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

// globMeta reports whether a pattern component has an unescaped
// metacharacter.
func globMeta(p string) bool {
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '*', '?', '[':
			return true
		}
	}
	return false
}

// literalGlobPrefix returns the leading components of pattern that contain
// no metacharacter, unquoted ("" when the first component is a pattern).
func literalGlobPrefix(pattern string) string {
	parts := strings.Split(pattern, "/")
	n := 0
	for n < len(parts) && !globMeta(parts[n]) {
		n++
	}
	if n == len(parts) {
		n--
	}
	prefix := strings.Join(parts[:n], "/")
	if prefix == "" && strings.HasPrefix(pattern, "/") {
		return "/"
	}
	return unquoteGlob(prefix)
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
