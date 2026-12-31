package tui

import (
	"strings"

	"github.com/alecthomas/chroma/v2"
	"github.com/alecthomas/chroma/v2/lexers"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	gfm "github.com/yuin/goldmark/extension/ast"
)

func (r *mdRenderer) codeBlock(lang, src string, width int, active bool) mdBlock {
	th := r.th
	lang = strings.ToLower(SafeLine(lang))
	src = SafeText(src)
	code := strings.TrimSuffix(src, "\n")
	b := mdBlock{code: true, source: src}
	label := clipDisplay(fallback(lang, "code"), width-2)
	b.lines = []string{th.AccentPlain.Render("╭ ") + th.MutedBold.Render(label)}
	var spans []cellSpan
	switch {
	case lang == "diff" || lang == "patch":
		for line := range strings.SplitAfterSeq(code, "\n") {
			st := th.Code
			switch {
			case strings.HasPrefix(line, "+"):
				st = th.DiffAdd
			case strings.HasPrefix(line, "-"):
				st = th.DiffDel
			case strings.HasPrefix(line, "@@"):
				st = th.CodeAccent
			}
			spans = append(spans, span(line, st))
		}
	case !active && lang != "" && len(lang) <= 40 && len(code) <= 32<<10:
		spans = highlightCode(th, lang, code)
	}
	if spans == nil {
		spans = []cellSpan{span(code, th.Code)}
	}
	for _, line := range mdWrap(spans, width-2, true) {
		b.lines = append(b.lines, th.BorderControl.Render("│ ")+line)
	}
	return b
}

// Keep the transcript readable if a lexer fails, panics or normalizes
// whitespace. Tokens are only style hints, never a source of new text.
func highlightCode(th Theme, lang, code string) (spans []cellSpan) {
	defer func() {
		if recover() != nil {
			spans = nil
		}
	}()
	lexer := lexers.Get(lang)
	if lexer == nil {
		return nil
	}
	iter, err := chroma.Coalesce(lexer).Tokenise(nil, code)
	if err != nil {
		return nil
	}
	rest := code
	for tok := iter(); tok != chroma.EOF; tok = iter() {
		if !strings.HasPrefix(rest, tok.Value) {
			return nil
		}
		rest = rest[len(tok.Value):]
		spans = append(spans, span(tok.Value, tokenStyle(th, tok.Type)))
	}
	if rest != "" {
		return nil
	}
	return spans
}

func tokenStyle(th Theme, typ chroma.TokenType) lipgloss.Style {
	switch {
	case typ.InCategory(chroma.Comment):
		return th.CodeMuted.Italic(true)
	case typ.InCategory(chroma.Keyword):
		return th.CodeAccent
	case typ.InSubCategory(chroma.LiteralString):
		return th.SunkenOK
	case typ.InSubCategory(chroma.LiteralNumber):
		return th.SunkenApricot
	case typ == chroma.NameFunction || typ == chroma.NameTag || typ == chroma.NameBuiltin:
		return th.SunkenWarn
	case typ == chroma.NameAttribute || typ == chroma.NameClass:
		return th.SunkenAccent
	}
	return th.Code
}

// Grow the widest columns together, leaving short columns at their natural
// sizes. If even the minimum widths do not fit, the viewport can pan.
func tableWidths(natural []int, width int) ([]int, int) {
	seps := max(0, len(natural)-1) * 3
	sizes := make([]int, len(natural))
	total := seps
	for i, w := range natural {
		sizes[i] = min(w, 8)
		total += sizes[i]
	}
	for total < width {
		prev := total
		for i, w := range natural {
			if total < width && sizes[i] < w {
				sizes[i]++
				total++
			}
		}
		if prev == total {
			break
		}
	}
	return sizes, max(0, total-width)
}

func (r *mdRenderer) table(b *mdBlock, table *gfm.Table, width int) {
	th := r.th
	natural := make([]int, len(table.Alignments))
	var rows [][][]cellSpan
	for tr := table.FirstChild(); tr != nil; tr = tr.NextSibling() {
		row := make([][]cellSpan, len(natural))
		style := th.Body
		if len(rows) == 0 {
			style = th.Bold
		}
		i := 0
		for td := tr.FirstChild(); td != nil && i < len(row); td = td.NextSibling() {
			row[i] = r.inline(b, td, style)
			natural[i] = max(natural[i], 3, spansWidth(row[i]))
			i++
		}
		rows = append(rows, row)
	}
	sizes, overflow := tableWidths(natural, width)
	b.overflow = overflow
	sep := th.BorderControl.Render(" │ ")
	for j, row := range rows {
		cells := make([][]string, len(row))
		height := 1
		for i, cell := range row {
			cells[i] = mdWrap(cell, sizes[i], false)
			height = max(height, len(cells[i]))
		}
		for k := range height {
			var cols []string
			for i, cell := range cells {
				s := ""
				if k < len(cell) {
					s = cell[k]
				}
				pad := max(0, sizes[i]-ansi.StringWidth(s))
				left := 0
				switch table.Alignments[i] {
				case gfm.AlignRight:
					left = pad
				case gfm.AlignCenter:
					left = pad / 2
				}
				cols = append(cols, strings.Repeat(" ", left)+s+strings.Repeat(" ", pad-left))
			}
			b.lines = append(b.lines, strings.Join(cols, sep))
		}
		if j == 0 {
			var bars []string
			for _, size := range sizes {
				bars = append(bars, strings.Repeat("─", size))
			}
			b.lines = append(b.lines, th.BorderControl.Render(strings.Join(bars, "─┼─")))
		}
	}
}
