// Renders agent events, streamed responses, and tool results for the run command.

package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/term"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

type renderer struct {
	mu         sync.Mutex
	out        io.Writer
	errOut     io.Writer
	color      bool
	midLine    bool
	skipped    string
	noTerminal bool
}

func newRenderer(out, errOut io.Writer) *renderer {
	return &renderer{out: out, errOut: errOut, color: colorEnabled(errOut)}
}

func colorEnabled(w io.Writer) bool {
	if _, set := os.LookupEnv("NO_COLOR"); set {
		return false
	}
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func safeLine(s string) string { return secrets.Mask(termui.SanitizeLine(secrets.Mask(s))) }

func safeText(s string) string { return secrets.Mask(termui.Sanitize(secrets.Mask(s))) }

func (r *renderer) paint(code, s string) string {
	if !r.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (r *renderer) endText() {
	if r.midLine {
		_, _ = io.WriteString(r.out, "\n")
		r.midLine = false
	}
}

func (r *renderer) status(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.endText()
	_, _ = fmt.Fprintln(r.errOut, safeLine(fmt.Sprintf(format, args...)))
}

func (r *renderer) notice(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.endText()
	_, _ = fmt.Fprintln(r.errOut, r.paint("33", "! "+safeLine(s)))
}

func (r *renderer) OnEvent(e agent.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch e.Kind {
	case agent.EventText:
		text := safeText(e.Text)
		if text == "" {
			return
		}
		_, _ = io.WriteString(r.out, text)
		r.midLine = !strings.HasSuffix(text, "\n")
	case agent.EventToolStarted:
		r.endText()
		line := "→ " + safeLine(e.Tool.Name)
		if s := safeLine(e.Tool.Summary); s != "" {
			line += ": " + clipRunes(s, 120)
		}
		switch e.Tool.Confinement {
		case "confined":
			line += " (confined)"
		case "unconfined":
			line += " (UNCONFINED)"
		case "project sandbox", "project sandbox with network":
			line += " (" + e.Tool.Confinement + ")"
		}
		_, _ = fmt.Fprintln(r.errOut, r.paint("2", line))
	case agent.EventToolFinished:
		r.endText()
		_, _ = fmt.Fprintln(r.errOut, r.finishedLine(e.Tool))
	case agent.EventNotice:
		r.endText()
		_, _ = fmt.Fprintln(r.errOut, r.paint("33", "! "+safeLine(e.Text)))
	}
}

func (r *renderer) finishedLine(t *agent.ToolEvent) string {
	detail := clipRunes(safeLine(t.Detail), 200)
	lines := fmt.Sprintf("%d lines", t.Lines)
	if t.Lines == 1 {
		lines = "1 line"
	}
	if t.Truncated {
		lines += " (truncated)"
	}
	if t.Taint != "" {
		lines += " [untrusted: " + clipRunes(safeLine(t.Taint), 60) + "]"
	}
	if t.Unapproved != "" {
		lines += " · " + safeLine(t.Unapproved)
	}
	if t.Review != "" && t.Status != agent.ToolBlocked {
		lines += " · " + safeLine(t.Review)
	}
	switch t.Status {
	case agent.ToolOK:
		return r.paint("32", "✓ "+lines)
	case agent.ToolFailed:
		if detail == "" {
			detail = "failed"
		}
		return r.paint("31", "✗ "+detail+" · "+lines)
	case agent.ToolDenied:
		return r.paint("31", "✗ denied by policy: "+detail)
	case agent.ToolBlocked:
		return r.paint("31", "✗ blocked by reviewer: "+safeLine(t.Detail))
	case agent.ToolRefused:
		return r.paint("31", "✗ refused: "+detail)
	case agent.ToolRejected:
		if r.noTerminal {
			return r.paint("33", "Skipped. Approval requires a terminal.")
		}
		return r.paint("31", "✗ "+detail)
	case agent.ToolDeferred:
		if r.skipped != "" {
			return r.paint("33", r.skipped)
		}
		return r.paint("33", "Skipped. This action requires approval.")
	case agent.ToolCancelled:
		return r.paint("33", "✗ cancelled")
	case agent.ToolSkipped:
		return r.paint("33", "✗ not run: "+detail)
	case agent.ToolCrashed:
		return r.paint("31", "✗ the tool crashed; its outcome is unknown")
	default:
		return r.paint("31", "✗ error: "+detail)
	}
}

func (r *renderer) finish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.endText()
}

func clipRunes(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-1]) + "…"
}
