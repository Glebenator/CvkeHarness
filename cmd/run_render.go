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

// renderer prints the agent's event stream: assistant text to out, the
// status header, tool activity and notices to errOut. Every model- or
// tool-originated string is masked and terminal-sanitized here even though
// the loop already did so: the renderer is the UI boundary.
type renderer struct {
	mu      sync.Mutex
	out     io.Writer
	errOut  io.Writer
	color   bool
	midLine bool // out's last byte was not a newline
	// skipped replaces the deferred line (unattended runs).
	skipped string
	// noTerminal: approval prompts cannot be shown, so every rejection is
	// a skip for lack of a terminal.
	noTerminal bool
}

func newRenderer(out, errOut io.Writer) *renderer {
	return &renderer{out: out, errOut: errOut, color: colorEnabled(errOut)}
}

// colorEnabled reports whether w is a terminal and NO_COLOR is unset.
func colorEnabled(w io.Writer) bool {
	if _, set := os.LookupEnv("NO_COLOR"); set {
		return false
	}
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// safeLine makes untrusted text one terminal-safe line: masked, sanitized,
// masked again (a secret split by an escape sequence is whole once the
// sequence is stripped).
func safeLine(s string) string { return secrets.Mask(termui.SanitizeLine(secrets.Mask(s))) }

// safeText is safeLine for multi-line text (newlines and tabs kept).
func safeText(s string) string { return secrets.Mask(termui.Sanitize(secrets.Mask(s))) }

func (r *renderer) paint(code, s string) string {
	if !r.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// endText terminates a partial assistant line before other output.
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

// OnEvent implements agent.Observer.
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

// finish ends the answer with a newline.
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
