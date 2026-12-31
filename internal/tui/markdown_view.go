package tui

import (
	"context"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/atotto/clipboard"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

type mdID struct{ item, block, link int }

type mdTarget struct {
	mdID
	line int
	url  string
}

type mdView struct {
	raw, pending bool
	targets      []mdTarget
	focus        *mdID
	folded       map[mdID]bool
	pan          int
	note         string
}

func (m *mdView) resetFocus() {
	m.focus, m.pan, m.note = nil, 0, ""
}

func (c *ChatView) appendAnswer(lines []string, item, width int) []string {
	it, th, m := &c.items[item], c.theme, &c.md
	if th.Plain || m.raw {
		src := strings.ReplaceAll(SafeText(it.text), "\t", "    ")
		lead := "    "
		if !th.Plain {
			lead = "  " + th.Border.Render("│ ")
		}
		for _, line := range wrapPlain(src, width) {
			lines = append(lines, lead+line)
		}
		return lines
	}
	streaming := c.running && item == len(c.items)-1
	if it.markdown == nil {
		it.markdown = &mdCache{}
	}
	blocks, pending := it.markdown.render(th, it.text, width, streaming, c.now())
	m.pending = m.pending || pending
	hidden := 0
	gutter := "  " + th.Border.Render("│ ")
	for i, b := range blocks {
		if hidden > 0 && (b.heading == 0 || b.heading > hidden) {
			continue
		}
		hidden = 0
		if b.gap {
			lines = append(lines, gutter)
		}
		id := mdID{item, i, 0}
		if !streaming {
			if b.heading > 0 || b.code || b.overflow > 0 {
				m.targets = append(m.targets, mdTarget{id, len(lines), ""})
			}
			for k, u := range b.links {
				m.targets = append(m.targets, mdTarget{mdID{item, i, k + 1}, len(lines), u})
			}
		}
		selected := m.focus != nil && m.focus.item == item && m.focus.block == i
		pan := 0
		if selected {
			pan = min(m.pan, b.overflow)
		}
		for j, line := range b.lines {
			lead := gutter
			if j == 0 && selected {
				lead = "  " + th.Accent.Render("▶ ")
			}
			if b.overflow > 0 {
				line = ansi.Cut(line, pan, pan+width)
				if pan > 0 {
					lead = lead + th.Accent.Render("‹")
				}
				if pan < b.overflow {
					line += th.Accent.Render("›")
				}
			}
			if m.folded[id] {
				hidden = b.heading
				lines = append(lines, lead+th.Accent.Render("▸ ")+ansi.Truncate(line, width-2, "…"))
				break
			}
			lines = append(lines, lead+line)
		}
	}
	return lines
}

func (c *ChatView) mdSelection() (mdTarget, *mdBlock) {
	if c.md.focus != nil {
		for _, t := range c.md.targets {
			if t.mdID == *c.md.focus {
				return t, &c.items[t.item].markdown.blocks[t.block]
			}
		}
	}
	return mdTarget{}, nil
}

func (c *ChatView) mdPanEnabled() bool {
	_, b := c.mdSelection()
	return c.transcriptFocus && b != nil && b.overflow > 0
}

func (c *ChatView) mdHints() []KeyHint {
	hints := []KeyHint{{"p/n", "Blocks"}}
	t, b := c.mdSelection()
	switch {
	case t.url != "":
		hints = append(hints, KeyHint{"o", "Open link"}, KeyHint{"y", "Copy URL"})
	case b != nil && b.code:
		hints = append(hints, KeyHint{"y", "Copy code"}, KeyHint{"Enter", "Fold"})
	case b != nil && b.heading > 0:
		hints = append(hints, KeyHint{"Enter", "Fold section"})
	case b != nil && b.overflow > 0:
		hints = append(hints, KeyHint{"←→", "Pan table"})
	}
	if c.md.raw {
		return []KeyHint{{"m", "Render"}, {"↑↓", "Scroll"}, {"Esc", "Type"}}
	}
	return append(hints, KeyHint{"m", "Source"}, KeyHint{"Esc", "Type"}, KeyHint{"↑↓", "Scroll"}, KeyHint{"[ ]", "Tools"})
}

func (c *ChatView) mdStatus() string {
	if c.md.note != "" {
		return c.md.note
	}
	if c.md.raw {
		return "Markdown source · m to render"
	}
	if t, b := c.mdSelection(); b != nil {
		switch {
		case t.url != "":
			return "Link · " + t.url
		case b.code:
			return "Code · y to copy · Enter to fold or expand"
		case b.heading > 0:
			return "Section · Enter to fold or expand"
		case b.overflow > 0:
			return "Wide table · ← → to pan"
		}
	}
	return "Browsing the transcript · i or Esc to type"
}

// Only direct, single key presses in transcript mode can copy or open.
// Neither parsing a reply nor pasting text can trigger these actions.
func (c *ChatView) mdKey(ks string) (bool, tea.Cmd) {
	m := &c.md
	m.note = ""
	c.ensureLines()
	t, b := c.mdSelection()
	switch ks {
	case "m":
		m.raw = !m.raw
		m.resetFocus()
	case "n", "p":
		if len(m.targets) == 0 {
			return true, nil
		}
		d := 1
		if ks == "p" {
			d = -1
		}
		next := 0
		if d < 0 {
			next = len(m.targets) - 1
		}
		for i, candidate := range m.targets {
			if b != nil && t.mdID == candidate.mdID {
				next = (i + d + len(m.targets)) % len(m.targets)
				break
			}
			if b == nil && d > 0 && candidate.line >= c.scrollOffset {
				next = i
				break
			}
			if b == nil && d < 0 && candidate.line < c.scrollOffset+c.viewportHeight() {
				next = i
			}
		}
		id := m.targets[next].mdID
		m.focus, m.pan = &id, 0
		c.toolSelected = false
	case "enter", " ":
		if b == nil {
			return false, nil
		}
		if t.url != "" || (!b.code && b.heading == 0) {
			return true, nil
		}
		if m.folded == nil {
			m.folded = make(map[mdID]bool)
		}
		m.folded[t.mdID] = !m.folded[t.mdID]
	case "left", "right":
		if !c.mdPanEnabled() {
			return false, nil
		}
		d := 6
		if ks == "left" {
			d = -d
		}
		m.pan = min(b.overflow, max(0, m.pan+d))
	case "y":
		if b == nil || (t.url == "" && !b.code) {
			return true, nil
		}
		s := fallback(t.url, b.source)
		return true, func() tea.Msg {
			if clipboard.WriteAll(s) != nil {
				return mdNotice("Clipboard unavailable")
			}
			return mdNotice("Copied to clipboard")
		}
	case "o":
		if !webLink(t.url) {
			return true, nil
		}
		return true, func() tea.Msg { return openWebLink(t.url) }
	default:
		return false, nil
	}
	c.dirty, c.follow = true, false
	c.ensureLines()
	if selected, block := c.mdSelection(); block != nil {
		c.scrollOffset = min(c.maxOffset(), max(0, selected.line-1))
	}
	return true, nil
}

type mdNotice string

func webLink(s string) bool {
	if strings.ContainsAny(s, "\\ \t\r\n") || strings.Contains(s, "REDACTED") {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil
}

func openWebLink(dest string) mdNotice {
	const failed = mdNotice("Could not open link · y to copy URL")
	if !webLink(dest) {
		return failed
	}
	var path string
	switch runtime.GOOS {
	case "darwin":
		path = "/usr/bin/open"
	case "linux":
		path = "/usr/bin/xdg-open"
	default:
		return failed
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, path, dest).Run() != nil {
		return failed
	}
	return mdNotice("Opened link in browser")
}
