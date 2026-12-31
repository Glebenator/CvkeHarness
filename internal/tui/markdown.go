// Markdown layout is restricted to assistant text. The parser never produces
// terminal escapes, tool records or approval controls.
package tui

import (
	"bytes"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	gfm "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

var answerParser = goldmark.New(goldmark.WithExtensions(extension.GFM)).Parser()

type mdBlock struct {
	lines    []string
	gap      bool
	heading  int
	code     bool
	source   string
	links    []string
	overflow int
}

type mdCache struct {
	width, size int
	at          time.Time
	streaming   bool
	blocks      []mdBlock
	// During streaming, retain only the prefix before a known top-level
	// block boundary. The last block can still change kind (e.g. a table).
	prefix   string
	complete int
}

const markdownInterval = 50 * time.Millisecond

// Goldmark pads sparse table rows to the header width. Bound that expansion
// before parsing and keep unusually large replies readable as source.
func markdownFits(src string) bool {
	if len(src) > 256<<10 || strings.Count(src, "\n") > 4096 {
		return false
	}
	for line := range strings.SplitSeq(src, "\n") {
		if strings.Count(line, "|") > 64 {
			return false
		}
	}
	return true
}

func (cache *mdCache) render(th Theme, src string, width int, streaming bool, now time.Time) ([]mdBlock, bool) {
	// Assistant items are append-only. A width change or turn completion
	// always gets a fresh parse, including document-wide reference links.
	same := cache.width == width && streaming == cache.streaming
	if same && cache.size == len(src) {
		return cache.blocks, false
	}
	if same && streaming && now.Sub(cache.at) < markdownInterval {
		return cache.blocks, true
	}
	clean := SafeText(src) // Recheck secrets split across successive deltas.
	if !same || !strings.HasPrefix(clean, cache.prefix) {
		cache.complete, cache.prefix = 0, ""
	}
	if !markdownFits(clean) {
		*cache = mdCache{width: width, size: len(src), at: now, streaming: streaming, blocks: []mdBlock{{lines: wrapPlain(clean, width)}}}
		return cache.blocks, false
	}
	r := mdRenderer{th: th, src: []byte(clean[len(cache.prefix):]), blocks: cache.blocks[:cache.complete]}
	root := answerParser.Parse(text.NewReader(r.src))
	for n := root.FirstChild(); n != nil; n = n.NextSibling() {
		if streaming && n == root.LastChild() && n.PreviousSibling() != nil {
			if off := r.blockStart(n); off > 0 {
				cache.prefix, cache.complete = clean[:len(cache.prefix)+off], len(r.blocks)
			}
		}
		r.block(n, width, 0, streaming && n == root.LastChild())
	}
	cache.width, cache.size, cache.at, cache.streaming = width, len(src), now, streaming
	cache.blocks = r.blocks
	return cache.blocks, false
}

type mdRenderer struct {
	th     Theme
	src    []byte
	blocks []mdBlock
}

func (r *mdRenderer) blockStart(n ast.Node) int {
	var pos int
	switch v := n.(type) {
	case *ast.Paragraph, *ast.Heading:
		if n.Lines().Len() == 0 {
			return 0
		}
		pos = n.Lines().At(0).Start
	case *ast.FencedCodeBlock:
		if v.Info == nil {
			return 0
		}
		pos = v.Info.Segment.Start
	default:
		return 0
	}
	return bytes.LastIndexByte(r.src[:pos], '\n') + 1
}

func (r *mdRenderer) block(n ast.Node, width, depth int, active bool) {
	th := r.th
	start := len(r.blocks)
	b := mdBlock{}
	switch v := n.(type) {
	case *ast.List:
		num := v.Start
		for li := v.FirstChild(); li != nil; li = li.NextSibling() {
			marker := "• "
			if v.IsOrdered() {
				marker = itoa(num) + string(v.Marker) + " "
				num++
			}
			r.container(li, marker, strings.Repeat(" ", ansi.StringWidth(marker)), width, depth, active)
		}
	case *ast.Blockquote:
		r.container(v, "│ ", "│ ", width, depth, active)
	case *ast.FencedCodeBlock:
		b = r.codeBlock(string(v.Language(r.src)), string(v.Lines().Value(r.src)), width, active)
	case *ast.CodeBlock:
		b = r.codeBlock("", string(v.Lines().Value(r.src)), width, active)
	case *ast.ThematicBreak:
		b.lines = []string{th.Border.Render(strings.Repeat("─", width))}
	case *ast.HTMLBlock:
		// Literal only, including the closing tag.
		s := string(v.Lines().Value(r.src))
		if v.HasClosure() {
			s += string(v.ClosureLine.Value(r.src))
		}
		b.lines = wrapPlain(strings.TrimSuffix(s, "\n"), width)
	case *gfm.Table:
		r.table(&b, v, width)
	default:
		style := th.Body
		if h, ok := n.(*ast.Heading); ok {
			if depth == 0 {
				b.heading = h.Level
			}
			switch h.Level {
			case 1:
				style = th.AccentUL
			case 2:
				style = th.Accent
			case 3:
				style = th.Bold
			default:
				style = th.MutedBold
			}
		}
		if n.HasChildren() {
			b.lines = mdWrap(r.inline(&b, n, style), width, false)
		}
	}
	if len(b.lines) > 0 {
		r.blocks = append(r.blocks, b)
	}
	if len(r.blocks) > start {
		// Goldmark's table transformer does not propagate the paragraph gap.
		_, table := n.(*gfm.Table)
		r.blocks[start].gap = start > 0 && (table || n.HasBlankPreviousLines())
	}
}

func (r *mdRenderer) container(n ast.Node, first, rest string, width, depth int, active bool) {
	start := len(r.blocks)
	indent := ansi.StringWidth(first)
	if width-indent < 6 || depth >= 12 {
		first, rest, indent = "", "", 0
	}
	for child := n.FirstChild(); child != nil; child = child.NextSibling() {
		r.block(child, width-indent, depth+1, active && child == n.LastChild())
	}
	if len(r.blocks) == start {
		r.blocks = append(r.blocks, mdBlock{lines: []string{""}})
	}
	for i := start; i < len(r.blocks); i++ {
		b := &r.blocks[i]
		for j, line := range b.lines {
			b.lines[j] = r.th.AccentPlain.Render(first) + line
			first = rest
		}
	}
}

func mdText(s []byte) string {
	if !bytes.ContainsAny(s, "&\\") {
		return string(s)
	}
	// Decoding entities can introduce new controls, even in sanitized input.
	return SafeLine(string(util.ResolveEntityNames(util.ResolveNumericReferences(util.UnescapePunctuations(s)))))
}

func (r *mdRenderer) inline(b *mdBlock, parent ast.Node, style lipgloss.Style) []cellSpan {
	var out []cellSpan
	for n := parent.FirstChild(); n != nil; n = n.NextSibling() {
		st := style
		switch v := n.(type) {
		case *ast.Text:
			s := mdText(v.Value(r.src))
			if v.SoftLineBreak() || v.HardLineBreak() {
				s += "\n"
			}
			out = append(out, span(s, st))
			continue
		case *ast.String:
			out = append(out, span(string(v.Value), st))
			continue
		case *ast.CodeSpan:
			var code strings.Builder
			for t := v.FirstChild(); t != nil; t = t.NextSibling() {
				code.Write(t.(*ast.Text).Value(r.src))
			}
			out = append(out, span(strings.ReplaceAll(code.String(), "\n", " "), r.th.SunkenAccent))
			continue
		case *ast.RawHTML:
			out = append(out, span(string(v.Segments.Value(r.src)), r.th.Muted))
			continue
		case *ast.Emphasis:
			if v.Level == 2 {
				st = st.Bold(true)
			} else {
				st = st.Italic(true)
			}
		case *gfm.Strikethrough:
			st = st.Strikethrough(true)
		case *gfm.TaskCheckBox:
			if v.IsChecked {
				out = append(out, span("☑ ", r.th.OK))
			} else {
				out = append(out, span("☐ ", r.th.Muted))
			}
			continue
		case *ast.Link, *ast.Image, *ast.AutoLink:
			var dest string
			switch link := n.(type) {
			case *ast.Link:
				dest = mdText(link.Destination)
			case *ast.Image:
				dest = mdText(link.Destination)
			case *ast.AutoLink:
				dest = string(link.URL(r.src))
			}
			dest = SafeLine(dest)
			if n.HasChildren() {
				out = append(out, r.inline(b, n, st.Underline(true))...)
				out = append(out, span(" ("+dest+")", r.th.AccentPlain))
			} else {
				out = append(out, span(dest, r.th.AccentPlain.Underline(true)))
			}
			if webLink(dest) {
				b.links = append(b.links, dest)
			}
			continue
		}
		out = append(out, r.inline(b, n, st)...)
	}
	return out
}

// Wrap before emitting ANSI so every visual line has balanced styles even
// when the viewport starts in the middle of a paragraph or a code token.
func mdWrap(spans []cellSpan, width int, literal bool) []string {
	var plain strings.Builder
	for i := range spans {
		spans[i].text = strings.ReplaceAll(spans[i].text, "\t", "    ")
		plain.WriteString(spans[i].text)
	}
	s := plain.String()
	// Styling can join previously separated pieces of a credential.
	if !literal {
		if clean := SafeText(s); clean != s {
			return wrapPlain(clean, width)
		}
	}
	var wrapped string
	if literal {
		wrapped = ansi.Hardwrap(s, width, true)
	} else {
		wrapped = ansi.Wrap(s, width, "")
	}
	lines := strings.Split(wrapped, "\n")
	for i, line := range lines {
		if line == "" {
			continue
		}
		skip := strings.Index(s, line)
		if skip < 0 {
			return strings.Split(wrapped, "\n")
		}
		s = s[skip+len(line):]
		var row strings.Builder
		for left := len(line); left > 0; {
			cur := &spans[0]
			drop := min(skip, len(cur.text))
			skip -= drop
			cur.text = cur.text[drop:]
			take := min(len(cur.text), left)
			if take > 0 {
				row.WriteString(cur.style.Render(cur.text[:take]))
			}
			left -= take
			cur.text = cur.text[take:]
			if cur.text == "" {
				spans = spans[1:]
			}
		}
		lines[i] = row.String()
	}
	return lines
}
