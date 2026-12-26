// Provides cell-span layout primitives (rules, underline rails, chips, panels, boxes, and backdrops)
// mirroring tui-mockup/tui_render.js in Lip Gloss.

package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type cellSpan struct {
	text   string
	style  lipgloss.Style
	keepBg bool
}

func span(text string, st lipgloss.Style) cellSpan {
	return cellSpan{text: text, style: st}
}

func spanBg(text string, st lipgloss.Style) cellSpan {
	return cellSpan{text: text, style: st, keepBg: true}
}

func spanPlain(text string) cellSpan {
	return cellSpan{text: text}
}

func spansWidth(spans []cellSpan) int {
	w := 0
	for _, s := range spans {
		w += ansi.StringWidth(s.text)
	}
	return w
}

func clampSpans(spans []cellSpan, maxW int) []cellSpan {
	if maxW <= 0 {
		return nil
	}
	out := make([]cellSpan, 0, len(spans))
	used := 0
	for _, seg := range spans {
		if seg.text == "" {
			continue
		}
		sw := ansi.StringWidth(seg.text)
		if used+sw <= maxW {
			out = append(out, seg)
			used += sw
			continue
		}
		rem := maxW - used
		if rem > 0 {
			out = append(out, cellSpan{text: ansi.Truncate(seg.text, rem, ""), style: seg.style, keepBg: seg.keepBg})
			used += rem
		}
		break
	}
	return out
}

func clipSpans(spans []cellSpan, maxW int) []cellSpan {
	if spansWidth(spans) <= maxW {
		return spans
	}
	if maxW <= 1 {
		return clampSpans(spans, maxW)
	}
	cut := clampSpans(spans, maxW-1)
	var last cellSpan
	if len(cut) > 0 {
		last = cut[len(cut)-1]
	}
	return append(cut, cellSpan{text: "…", style: last.style, keepBg: last.keepBg})
}

func padSpans(spans []cellSpan, width int, fillStyle lipgloss.Style, keepBg bool) []cellSpan {
	clamped := clampSpans(spans, width)
	w := spansWidth(clamped)
	if w < width {
		clamped = append(clamped, cellSpan{text: strings.Repeat(" ", width-w), style: fillStyle, keepBg: keepBg})
	}
	return clamped
}

func joinSpanGroups(groups [][]cellSpan, sep cellSpan) []cellSpan {
	var out []cellSpan
	for i, g := range groups {
		if i > 0 && sep.text != "" {
			out = append(out, sep)
		}
		out = append(out, g...)
	}
	return out
}

func onBgSpans(th Theme, spans []cellSpan, bg lipgloss.TerminalColor) []cellSpan {
	if th.Plain || bg == nil {
		return spans
	}
	out := make([]cellSpan, len(spans))
	for i, s := range spans {
		if s.keepBg {
			out[i] = s
			continue
		}
		st := s.style
		if st.GetForeground() == (lipgloss.NoColor{}) {
			st = th.Body
		}
		out[i] = cellSpan{text: s.text, style: st.Background(bg), keepBg: true}
	}
	return out
}

func fillRowSpans(th Theme, spans []cellSpan, width int, bg lipgloss.TerminalColor) []cellSpan {
	clamped := clampSpans(spans, width)
	if th.Plain || bg == nil {
		return clamped
	}
	fill := th.Renderer.NewStyle().Background(bg)
	return padSpans(onBgSpans(th, clamped, bg), width, fill, true)
}

func selRowSpans(th Theme, spans []cellSpan, width int) []cellSpan {
	if th.Plain {
		return clampSpans(spans, width)
	}
	return fillRowSpans(th, spans, width, th.SelBg)
}

func renderSpans(th Theme, spans []cellSpan) string {
	var b strings.Builder
	if th.Plain {
		for _, s := range spans {
			b.WriteString(s.text)
		}
		return b.String()
	}
	for _, s := range spans {
		if s.text == "" {
			continue
		}
		b.WriteString(s.style.Render(s.text))
	}
	return b.String()
}

func renderSpanLines(th Theme, lines [][]cellSpan) []string {
	out := make([]string, len(lines))
	for i, ln := range lines {
		out[i] = renderSpans(th, ln)
	}
	return out
}

// lrSpans lays out left and right spans in width cells, dropping right before cutting left too short.
func lrSpans(left, right []cellSpan, width int) []cellSpan {
	rw := spansWidth(right)
	lw := spansWidth(left)
	if rw == 0 {
		return clipSpans(left, width)
	}
	if lw+2+rw <= width {
		out := make([]cellSpan, 0, len(left)+1+len(right))
		out = append(out, left...)
		out = append(out, spanPlain(strings.Repeat(" ", width-lw-rw)))
		out = append(out, right...)
		return out
	}
	room := width - rw - 2
	if room >= min(24, width/2) && room > 0 {
		clipped := clipSpans(left, room)
		out := make([]cellSpan, 0, len(clipped)+1+len(right))
		out = append(out, clipped...)
		out = append(out, spanPlain("  "))
		out = append(out, right...)
		return out
	}
	return clipSpans(left, width)
}

func ruleSpans(th Theme, width, indent int) []cellSpan {
	ch := "─"
	if th.Plain {
		ch = "-"
	}
	n := max(0, width-indent*2)
	var out []cellSpan
	if indent > 0 {
		out = append(out, spanPlain(strings.Repeat(" ", indent)))
	}
	return append(out, span(strings.Repeat(ch, n), th.Border))
}

func railRuleSpans(th Theme, cols, activeStart, activeLen, indent int) []cellSpan {
	w := max(1, cols-indent*2)
	h, heavy := "─", "━"
	if th.Plain {
		h, heavy = "-", "="
	}
	relStart := max(0, min(w, activeStart-indent))
	relLen := max(0, min(w-relStart, activeLen))
	var out []cellSpan
	if indent > 0 {
		out = append(out, spanPlain(strings.Repeat(" ", indent)))
	}
	if relLen <= 0 {
		return append(out, span(strings.Repeat(h, w), th.Border))
	}
	if relStart > 0 {
		out = append(out, span(strings.Repeat(h, relStart), th.Border))
	}
	out = append(out, span(strings.Repeat(heavy, relLen), th.RailAccent))
	if rem := w - relStart - relLen; rem > 0 {
		out = append(out, span(strings.Repeat(h, rem), th.Border))
	}
	return out
}

func titledRuleSpans(th Theme, title, rightText string, cols, indent int, titleStyle lipgloss.Style) []cellSpan {
	h := "─"
	if th.Plain {
		h = "-"
	}
	leftPart := []cellSpan{spanPlain(strings.Repeat(" ", indent)), span(title, titleStyle), spanPlain(" ")}
	var rightPart []cellSpan
	if rightText != "" {
		rightPart = []cellSpan{spanPlain(" "), span(rightText, th.Muted), spanPlain(strings.Repeat(" ", indent))}
	} else {
		rightPart = []cellSpan{spanPlain(strings.Repeat(" ", indent))}
	}
	dashN := max(1, cols-spansWidth(leftPart)-spansWidth(rightPart))
	all := make([]cellSpan, 0, len(leftPart)+1+len(rightPart))
	all = append(all, leftPart...)
	all = append(all, span(strings.Repeat(h, dashN), th.Border))
	all = append(all, rightPart...)
	return clipSpans(all, cols)
}

func ptrSpan(th Theme, sel bool) cellSpan {
	if !sel {
		return spanPlain("  ")
	}
	if th.Plain {
		return span("> ", th.Body)
	}
	return span("▸ ", th.Accent)
}

type chipKind int

const (
	chipOK chipKind = iota
	chipWarn
	chipDanger
	chipMuted
	chipNeutral
)

func chipSpan(th Theme, text string, kind chipKind) cellSpan {
	if th.Plain {
		return span("["+text+"]", th.Body)
	}
	var st lipgloss.Style
	switch kind {
	case chipOK:
		st = th.ChipOK
	case chipWarn:
		st = th.ChipWarn
	case chipDanger:
		st = th.ChipDanger
	case chipMuted:
		st = th.SurfaceMuted
	default:
		st = th.ChipNeutral
	}
	return spanBg(" "+text+" ", st)
}

func btnSpan(th Theme, label string, danger bool) cellSpan {
	if th.Plain {
		return span("[ "+label+" ]", th.Body)
	}
	if danger {
		return spanBg(" "+label+" ", th.BtnDanger)
	}
	return spanBg(" "+label+" ", th.Btn)
}

type boxBorderKind int

const (
	boxRounded boxBorderKind = iota
	boxNormal
	boxDouble
)

type boxGlyphs struct{ tl, tr, bl, br, h, v string }

func boxChars(kind boxBorderKind, plain bool) boxGlyphs {
	if kind == boxDouble {
		return boxGlyphs{"╔", "╗", "╚", "╝", "═", "║"}
	}
	if plain {
		return boxGlyphs{"+", "+", "+", "+", "-", "|"}
	}
	if kind == boxRounded {
		return boxGlyphs{"╭", "╮", "╰", "╯", "─", "│"}
	}
	return boxGlyphs{"┌", "┐", "└", "┘", "─", "│"}
}

func renderSpanBox(th Theme, content [][]cellSpan, innerW int, kind boxBorderKind, borderStyle lipgloss.Style, padX, padY int, fillBg lipgloss.TerminalColor) [][]cellSpan {
	ch := boxChars(kind, th.Plain)
	totalInner := innerW + padX*2
	var fillStyle lipgloss.Style
	keepFill := false
	if !th.Plain && fillBg != nil {
		fillStyle = th.Renderer.NewStyle().Background(fillBg)
		keepFill = true
	}
	padSeg := cellSpan{text: strings.Repeat(" ", padX), style: fillStyle, keepBg: keepFill}
	emptyInner := cellSpan{text: strings.Repeat(" ", totalInner), style: fillStyle, keepBg: keepFill}

	out := make([][]cellSpan, 0, len(content)+2+padY*2)
	out = append(out, []cellSpan{span(ch.tl+strings.Repeat(ch.h, totalInner)+ch.tr, borderStyle)})
	for range padY {
		out = append(out, []cellSpan{span(ch.v, borderStyle), emptyInner, span(ch.v, borderStyle)})
	}
	for _, ln := range content {
		var body []cellSpan
		if !th.Plain && fillBg != nil {
			body = fillRowSpans(th, ln, innerW, fillBg)
		} else {
			body = padSpans(ln, innerW, lipgloss.Style{}, false)
		}
		row := make([]cellSpan, 0, len(body)+4)
		row = append(row, span(ch.v, borderStyle))
		if padX > 0 {
			row = append(row, padSeg)
		}
		row = append(row, body...)
		if padX > 0 {
			row = append(row, padSeg)
		}
		row = append(row, span(ch.v, borderStyle))
		out = append(out, row)
	}
	for range padY {
		out = append(out, []cellSpan{span(ch.v, borderStyle), emptyInner, span(ch.v, borderStyle)})
	}
	out = append(out, []cellSpan{span(ch.bl+strings.Repeat(ch.h, totalInner)+ch.br, borderStyle)})
	return out
}

func panelizeSpans(th Theme, rows [][]cellSpan, cols int) [][]cellSpan {
	if th.Plain {
		return rows
	}
	w := max(4, cols-2)
	bg := th.Surface
	pad := []cellSpan{spanBg(strings.Repeat(" ", w), th.Renderer.NewStyle().Background(bg))}
	all := make([][]cellSpan, 0, len(rows)+2)
	all = append(all, pad)
	all = append(all, rows...)
	all = append(all, pad)
	out := make([][]cellSpan, len(all))
	for i, r := range all {
		filled := fillRowSpans(th, clampSpans(r, w), w, bg)
		row := make([]cellSpan, 0, len(filled)+2)
		row = append(row, spanPlain(" "))
		row = append(row, filled...)
		row = append(row, spanPlain(" "))
		out[i] = row
	}
	return out
}

func placeCenterSpans(th Theme, boxLines [][]cellSpan, width, height int, dimBackdrop bool) [][]cellSpan {
	bh := len(boxLines)
	bw := 0
	if bh > 0 {
		bw = spansWidth(boxLines[0])
	}
	topPad := max(0, (height-bh)/2)
	leftPad := max(0, (width-bw)/2)
	rightPad := max(0, width-leftPad-bw)
	dim := dimBackdrop && !th.Plain
	var emptyRow []cellSpan
	if dim {
		emptyRow = []cellSpan{spanBg(strings.Repeat(" ", width), th.Dim)}
	}
	out := make([][]cellSpan, 0, height)
	for i := 0; i < topPad && len(out) < height; i++ {
		out = append(out, emptyRow)
	}
	for i := 0; i < bh && len(out) < height; i++ {
		var row []cellSpan
		if leftPad > 0 {
			if dim {
				row = append(row, spanBg(strings.Repeat(" ", leftPad), th.Dim))
			} else {
				row = append(row, spanPlain(strings.Repeat(" ", leftPad)))
			}
		}
		row = append(row, boxLines[i]...)
		if rightPad > 0 && dim {
			row = append(row, spanBg(strings.Repeat(" ", rightPad), th.Dim))
		}
		out = append(out, clampSpans(row, width))
	}
	for len(out) < height {
		out = append(out, emptyRow)
	}
	return out
}

// placeCenterRendered centers an already-rendered block inside width×height, optionally on a dimmed backdrop.
func placeCenterRendered(th Theme, block string, width, height int, dimBackdrop bool) string {
	lines := strings.Split(block, "\n")
	bh := len(lines)
	bw := 0
	for _, l := range lines {
		if w := ansi.StringWidth(l); w > bw {
			bw = w
		}
	}
	topPad := max(0, (height-bh)/2)
	leftPad := max(0, (width-bw)/2)
	dim := dimBackdrop && !th.Plain
	empty := ""
	if dim {
		empty = th.Dim.Render(strings.Repeat(" ", width))
	}
	out := make([]string, 0, height)
	for i := 0; i < topPad && len(out) < height; i++ {
		out = append(out, empty)
	}
	for i := 0; i < bh && len(out) < height; i++ {
		line := lines[i]
		lw := ansi.StringWidth(line)
		rightPad := max(0, width-leftPad-lw)
		var b strings.Builder
		if leftPad > 0 {
			if dim {
				b.WriteString(th.Dim.Render(strings.Repeat(" ", leftPad)))
			} else {
				b.WriteString(strings.Repeat(" ", leftPad))
			}
		}
		b.WriteString(line)
		if rightPad > 0 && dim {
			b.WriteString(th.Dim.Render(strings.Repeat(" ", rightPad)))
		}
		out = append(out, clampFrame(b.String(), width))
	}
	for len(out) < height {
		out = append(out, empty)
	}
	return strings.Join(out, "\n")
}

// kvSpans builds label-column + wrapped-value span lines; continuation lines align under the value column.
type kvOpts struct {
	labelStyle lipgloss.Style
	valueSpans []cellSpan
	right      []cellSpan
	maxLines   int
}

func kvSpans(th Theme, indent, label string, labelW int, value string, valStyle lipgloss.Style, width int, opt kvOpts) [][]cellSpan {
	lblStyle := opt.labelStyle
	if lblStyle.GetForeground() == (lipgloss.NoColor{}) && !th.Plain {
		lblStyle = th.Muted
	}
	col := ansi.StringWidth(indent) + labelW
	avail := max(8, width-col)
	first := []cellSpan{spanPlain(indent), span(padTo(label, labelW), lblStyle)}
	if len(opt.valueSpans) > 0 {
		first = append(first, opt.valueSpans...)
		if len(opt.right) > 0 {
			return [][]cellSpan{lrSpans(first, opt.right, width)}
		}
		return [][]cellSpan{clipSpans(first, width)}
	}
	wrapped := wrapPlain(value, avail)
	if opt.maxLines > 0 && len(wrapped) > opt.maxLines {
		wrapped = wrapped[:opt.maxLines]
		li := len(wrapped) - 1
		if ansi.StringWidth(wrapped[li]) >= avail {
			wrapped[li] = clipDisplay(wrapped[li], avail)
		} else {
			wrapped[li] = clipDisplay(wrapped[li], max(1, avail-1)) + "…"
		}
	}
	first = append(first, span(wrapped[0], valStyle))
	var out [][]cellSpan
	if len(opt.right) > 0 {
		out = append(out, lrSpans(first, opt.right, width))
	} else {
		out = append(out, first)
	}
	contIndent := strings.Repeat(" ", col)
	for _, l := range wrapped[1:] {
		out = append(out, []cellSpan{spanPlain(contIndent), span(l, valStyle)})
	}
	return out
}

func wrapSpanRows(indent string, st lipgloss.Style, text string, width int) [][]cellSpan {
	avail := max(8, width-ansi.StringWidth(indent))
	wrapped := wrapPlain(text, avail)
	out := make([][]cellSpan, len(wrapped))
	for i, l := range wrapped {
		out[i] = []cellSpan{spanPlain(indent), span(l, st)}
	}
	return out
}

func fitSpanHeight(lines [][]cellSpan, height int) [][]cellSpan {
	if len(lines) > height {
		return lines[:height]
	}
	out := make([][]cellSpan, len(lines), height)
	copy(out, lines)
	for len(out) < height {
		out = append(out, nil)
	}
	return out
}

func fmtK(n int) string {
	if n >= 1000000 {
		s := strings.TrimSuffix(formatFloat1(float64(n)/1000000), ".0")
		return s + "M"
	}
	if n >= 1000 {
		s := strings.TrimSuffix(formatFloat1(float64(n)/1000), ".0")
		return s + "k"
	}
	return itoa(n)
}

func formatFloat1(f float64) string {
	// Avoid importing fmt just for 1-decimal rounding if not needed, or use strconv.
	tenths := int(f*10 + 0.5)
	return itoa(tenths/10) + "." + itoa(tenths%10)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func isProdEnvLabel(e string) bool {
	e = strings.ToLower(strings.TrimSpace(e))
	return e == "prod" || e == "production" || strings.HasPrefix(e, "prod-") || strings.HasSuffix(e, "-prod")
}

type envInfo struct {
	text string
	prod bool
	set  bool
}

func envDisplayInfo(env string, verified bool) envInfo {
	env = SafeLine(strings.TrimSpace(env))
	if env == "" {
		return envInfo{text: "environment not set", prod: false, set: false}
	}
	if isProdEnvLabel(env) {
		return envInfo{text: "Production", prod: true, set: true}
	}
	txt := capFirst(env)
	if !verified {
		txt += " (unverified)"
	}
	return envInfo{text: txt, prod: false, set: true}
}
