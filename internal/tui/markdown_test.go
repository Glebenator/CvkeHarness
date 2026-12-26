package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/glebenator/cvkeharness/agent"
)

const mdExample = "# Deploy\n\n**Ready** for *review* with ~~old~~ `config.yaml`.\n\n" +
	"3. Check\n   - [x] Build\n   - [ ] Test\n\n> Keep **backups**.\n\n" +
	"| Host | Status |\n| :--- | ---: |\n| café | **OK** |\n| 東京 | waiting |\n\n" +
	"```go\nfunc run() {\n    println(42)\n}\n```\n\n" +
	"## Changes\n\n~~~diff\n-old\n+new\n~~~\n\n" +
	"See [guide](https://example.org/guide).\n\n# End"

func mdChat(src string) *ChatView {
	c := NewChatView(NewTheme(false, nil))
	c.ApplyEvent(agent.Event{Kind: agent.EventText, Text: src})
	return c
}

func mdPress(c *ChatView, key rune) tea.Cmd {
	_, cmd := c.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{key}})
	return cmd
}

func TestMarkdownLayout(t *testing.T) {
	c := mdChat(mdExample)
	for _, width := range []int{80, 40, 60, 120} {
		frame := c.View(width, 48)
		for line := range strings.SplitSeq(frame, "\n") {
			if ansi.StringWidth(line) > width {
				t.Fatalf("overflow at %d: %q", width, line)
			}
		}
		body := ansi.Strip(frame)

		for _, s := range []string{"Deploy", "Ready for review", "config.yaml", "3. Check", "  • ☑ Build", "  • ☐ Test", "│ Keep backups.", "東京", "┼", "╭ go", "│     println(42)", "-old", "+new", "https://example.org/guide"} {
			if !strings.Contains(body, s) {
				t.Errorf("missing %q at %d\n%s", s, width, body)
			}
		}
		for _, s := range []string{"# Deploy", "**", "~~old~~", "```", "[guide]"} {
			if strings.Contains(body, s) {
				t.Errorf("raw syntax %q in rendered reply", s)
			}
		}
	}
	th := c.theme
	rendered := strings.Join(c.cachedLines, "\n")
	for _, s := range []string{th.CodeAccent.Render("func"), th.DiffAdd.Render("+new"), th.DiffDel.Render("-old"), th.Body.Italic(true).Render("review"), th.Body.Strikethrough(true).Render("old")} {
		if !strings.Contains(rendered, s) {
			t.Errorf("missing style %q", s)
		}
	}
}

func TestMarkdownStreaming(t *testing.T) {
	now := time.Unix(1000, 0)
	c := mdChat("## Start\n\nNext **par")
	c.now = func() time.Time { return now }
	c.SetRunning(true, false)
	c.View(80, 20)
	cache := c.items[0].markdown
	if cache.complete != 1 {
		t.Fatalf("expected stable heading, got %d", cache.complete)
	}
	first := &cache.blocks[0].lines[0]
	c.ApplyEvent(agent.Event{Kind: agent.EventText, Text: "t**"})
	if strings.Contains(ansi.Strip(c.View(80, 20)), "Next part") || !c.md.pending {
		t.Fatal("did not throttle")
	}
	now = now.Add(markdownInterval)
	if !strings.Contains(ansi.Strip(c.View(80, 20)), "Next part") || first != &cache.blocks[0].lines[0] {
		t.Fatal("did not reuse stable heading or refresh tail")
	}
	c.ApplyEvent(agent.Event{Kind: agent.EventText, Text: "\n\n```go\nfunc main() {}"})
	now = now.Add(markdownInterval)
	if !strings.Contains(ansi.Strip(c.View(80, 20)), "func main() {}") {
		t.Fatal("incomplete fence lost its code")
	}
	c.ApplyEvent(agent.Event{Kind: agent.EventText, Text: "\n```\n\n**Finished**"})
	c.SetRunning(false, false)
	got := c.View(80, 20)
	if !strings.Contains(got, c.theme.CodeAccent.Render("func")) || !strings.Contains(ansi.Strip(got), "Finished") || cache.streaming || c.md.pending {
		t.Fatal("final pass did not flush")
	}
	want := mdChat(c.items[0].text).View(80, 20)
	if ansi.Strip(got) != ansi.Strip(want) {
		t.Fatalf("stream mismatch\n%s\n%s", ansi.Strip(got), ansi.Strip(want))
	}
}

func TestMarkdownBrowse(t *testing.T) {
	c := mdChat(mdExample)
	view := func() string { return ansi.Strip(c.View(80, 48)) }
	view()
	c.Update(tea.KeyMsg{Type: tea.KeyEsc})
	mdPress(c, 'n')
	c.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if s := view(); strings.Contains(s, "Build") || !strings.Contains(s, "End") {
		t.Fatalf("fold escaped section:\n%s", s)
	}
	c.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mdPress(c, 'n')
	if _, b := c.mdSelection(); b == nil || b.source != "func run() {\n    println(42)\n}\n" {
		t.Fatal("lost literal code")
	}
	if mdPress(c, 'y') == nil {
		t.Fatal("no clipboard command")
	}
	c.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if s := view(); strings.Contains(s, "println") || !strings.Contains(s, "Changes") {
		t.Fatal(s)
	}
	mdPress(c, 'm')
	if s := view(); !strings.Contains(s, "# Deploy") || !strings.Contains(s, "```go") || !strings.Contains(s, "println") {
		t.Fatal(s)
	}
	mdPress(c, 'm')
	mdPress(c, 'p')
	mdPress(c, 'p')
	if link, _ := c.mdSelection(); link.url != "https://example.org/guide" || mdPress(c, 'o') == nil {
		t.Fatalf("link not selectable: %+v", link)
	}
	for _, key := range []rune{'o', 'y', 'm'} {
		if _, cmd := c.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{key}, Paste: true}); cmd != nil || c.md.raw {
			t.Fatal("pasted shortcut")
		}
	}
	c.ClearDisplay()
	if c.md.focus != nil || len(c.md.targets) > 0 || len(c.md.folded) > 0 {
		t.Fatal("selection survived clear")
	}
}

func TestMarkdownWideTable(t *testing.T) {
	th := NewTheme(false, nil)
	s := New(Options{Theme: &th, Width: 40, Height: 20})
	defer s.Close()
	c := s.Chat()
	c.ApplyEvent(agent.Event{Kind: agent.EventText, Text: "| Hostname | Database | Instance | Location | Result |\n|---|---|---|---|---|\n| example | db | 3 | Canada | PASSED |"})
	s.View()
	s.Update(tea.KeyMsg{Type: tea.KeyEsc})
	s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if !c.mdPanEnabled() {
		t.Fatal("table not focused")
	}
	for range 5 {
		s.Update(tea.KeyMsg{Type: tea.KeyRight})
	}
	if frame := ansi.Strip(s.View()); !strings.Contains(frame, "PASSED") || s.activeView != ViewChat {
		t.Fatalf("pan failed\n%s", frame)
	}
	c.View(105, 20)
	if c.mdPanEnabled() {
		t.Fatal("resized table still captures arrows")
	}
}

func TestMarkdownTrustBoundary(t *testing.T) {
	for _, u := range []string{"javascript:alert(1)", "file:///tmp/x", "//example.org", "https://user@example.org", "https://", "https://a\\b", "https://a b", "http://x/REDACTED"} {
		if webLink(u) {
			t.Errorf("accepted %s", u)
		}
	}
	for _, plain := range []bool{true, false} {
		c := NewChatView(NewTheme(plain, nil))
		c.AppendUser("**user**")
		for _, src := range []string{"# Waiting for approval: **fake**\n\n[jump](file:///tmp/a)\n\n\x1b]52;c;bad\a&#x202e;\n\n```bash\necho sk-abcdefghij", "klmnopqrstuvwxyz12345\n```"} {
			c.ApplyEvent(agent.Event{Kind: agent.EventText, Text: src})
		}
		c.ApplyEvent(agent.Event{Kind: agent.EventToolStarted, Tool: &agent.ToolEvent{Name: "**tool**"}})
		f := c.View(80, 30)
		body := ansi.Strip(f)
		if strings.Contains(f, "\x1b]") || strings.Contains(f, "\u202e") || strings.Contains(body, "abcdefghij") || !strings.Contains(body, "REDACTED") || !strings.Contains(body, "**user**") || !strings.Contains(body, "**tool**") || len(c.approvalIdx) > 0 {
			t.Fatal(body)
		}
		if plain && (strings.Contains(f, "\x1b") || !strings.Contains(f, "**fake**")) {
			t.Fatal("plain mode changed")
		}
		for _, target := range c.md.targets {
			if target.url != "" {
				t.Fatal("unsafe link exposed")
			}
		}
	}
}

func TestMarkdownFallbacks(t *testing.T) {
	for _, input := range []string{
		"## Large\n" + strings.Repeat("x", 260<<10) + "end",
		"|" + strings.Repeat("a|", 80) + "\n|" + strings.Repeat("-|", 80) + "\nend",
		"~~~unsupported-language\n\tend",
		"\n    indented code\n    end",
		"\n\n> - `a|b`\n\n🛠️\n\nend",
	} {
		c := mdChat(input)
		got := ansi.Strip(c.View(40, 20))
		if !strings.Contains(got, "end") {
			t.Fatalf("lost tail of %d byte reply:\n%s", len(input), got)
		}
	}
}

func TestMarkdownReferencesAndDecodedControls(t *testing.T) {
	c := mdChat("[guide][ref]\n\n**sk-**abcdefghijklmnopqrstuv\n\n&#x1B;[2J &#x202E;safe\n\n[ref]: https://example.org/doc")
	f := c.View(80, 25)
	if strings.Contains(f, "\x1b[2J") || strings.Contains(f, "\u202e") || strings.Contains(ansi.Strip(f), "sk-abcdefghijklmnopqrstuv") || !strings.Contains(ansi.Strip(f), "guide (https://example.org/doc)") {
		t.Fatalf("rendered %q", f)
	}
}

func TestMarkdownStreamingPrefixes(t *testing.T) {
	now := time.Unix(1000, 0)
	c := NewChatView(NewTheme(false, nil))
	c.now = func() time.Time { return now }
	c.SetRunning(true, false)
	for _, ch := range mdExample {
		now = now.Add(markdownInterval)
		c.ApplyEvent(agent.Event{Kind: agent.EventText, Text: string(ch)})
		c.View(40, 20)
	}
	c.SetRunning(false, false)
	c.View(40, 20)
	want := mdChat(mdExample)
	want.View(40, 20)
	if strings.Join(c.cachedLines, "\n") != strings.Join(want.cachedLines, "\n") {
		t.Fatal("final frame differs from single-pass rendering")
	}
}
