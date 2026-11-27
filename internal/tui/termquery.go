package tui

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
)

// DefaultBackgroundTimeout bounds how long "cvkeharness tui" waits for the
// terminal to answer its background-colour query before it starts with a
// dark-background palette. Local terminals answer in milliseconds; the
// bound only matters for terminals and ptys that never answer.
const DefaultBackgroundTimeout = 750 * time.Millisecond

// errNoQuery reports that the terminal was not asked (not a terminal, not in
// the foreground, or a platform without a query implementation).
var errNoQuery = errors.New("terminal not queried")

// DetectBackground asks the terminal on in/out for its background colour
// (OSC 11, followed by a cursor-position request every terminal answers so
// the wait ends as soon as the terminal has replied to both) and reports
// whether the background is dark. It waits at most timeout. answered is
// false when the terminal was not asked or did not report a colour; dark is
// then derived from COLORFGBG, or true.
//
// This is the only place the binary queries the terminal. Bubble Tea v1
// does it in a package init (removed by the local patch in
// third_party/bubbletea), which made every command stall on a terminal that
// does not answer.
func DetectBackground(in, out *os.File, timeout time.Duration) (dark, answered bool) {
	return detectBackground(in, out, timeout, true)
}

func detectBackground(in, out *os.File, timeout time.Duration, requireForeground bool) (dark, answered bool) {
	if !queryableTerm(os.Getenv("TERM")) || in == nil || out == nil {
		return fallbackDark(os.Getenv("COLORFGBG")), false
	}
	reply, err := queryBackground(in, out, timeout, requireForeground)
	if err == nil {
		if d, ok := parseBackgroundReply(reply); ok {
			return d, true
		}
	}
	return fallbackDark(os.Getenv("COLORFGBG")), false
}

// UseBackground fixes the background Lip Gloss assumes for adaptive colours,
// on the default renderer (used by Bubbles components) and on theme's, so
// no later render queries the terminal.
func UseBackground(theme *Theme, dark bool) {
	lipgloss.SetHasDarkBackground(dark)
	if theme != nil && theme.Renderer != nil {
		theme.Renderer.SetHasDarkBackground(dark)
	}
}

// queryableTerm mirrors termenv: screen and tmux multiplex several terminals
// and cannot answer OSC queries; dumb terminals answer nothing.
func queryableTerm(term string) bool {
	return !strings.HasPrefix(term, "screen") && !strings.HasPrefix(term, "tmux") && !strings.HasPrefix(term, "dumb")
}

// cursorReportEnd returns the index just past the first cursor-position
// report (ESC [ row ; col R) in b, or -1.
func cursorReportEnd(b []byte) int {
	for i := 0; i+1 < len(b); i++ {
		if b[i] != 0x1b || b[i+1] != '[' {
			continue
		}
		semi, digits := false, 0
	scan:
		for j := i + 2; j < len(b); j++ {
			switch c := b[j]; {
			case c >= '0' && c <= '9':
				digits++
			case c == ';' && !semi && digits > 0:
				semi, digits = true, 0
			case c == 'R' && semi && digits > 0:
				return j + 1
			default:
				break scan
			}
		}
	}
	return -1
}

// parseBackgroundReply extracts the OSC 11 reply
// ("ESC ] 11 ; rgb:RRRR/GGGG/BBBB" terminated by BEL or ESC \) from reply and
// reports whether the colour is dark (HSL lightness below one half, as
// termenv decides).
func parseBackgroundReply(reply string) (dark, ok bool) {
	i := strings.Index(reply, "\x1b]11;")
	if i < 0 {
		return false, false
	}
	body := reply[i+len("\x1b]11;"):]
	if end := strings.IndexAny(body, "\a\x1b"); end >= 0 {
		body = body[:end]
	} else {
		return false, false
	}
	spec, found := strings.CutPrefix(body, "rgb:")
	if !found {
		spec, found = strings.CutPrefix(body, "rgba:")
		if !found {
			return false, false
		}
	}
	parts := strings.Split(spec, "/")
	if len(parts) < 3 {
		return false, false
	}
	var ch [3]float64
	for k := range 3 {
		p := parts[k]
		if len(p) == 0 || len(p) > 4 {
			return false, false
		}
		v, err := strconv.ParseUint(p, 16, 16)
		if err != nil {
			return false, false
		}
		ch[k] = float64(v) / float64(uint64(1)<<(4*len(p))-1)
	}
	hi, lo := max(ch[0], ch[1], ch[2]), min(ch[0], ch[1], ch[2])
	return (hi+lo)/2 < 0.5, true
}

// fallbackDark reads the COLORFGBG hint ("fg;bg", some terminals set it):
// light grey and white backgrounds are light, everything else is dark.
func fallbackDark(colorFGBG string) bool {
	if i := strings.LastIndexByte(colorFGBG, ';'); i >= 0 {
		if bg, err := strconv.Atoi(colorFGBG[i+1:]); err == nil {
			return bg != 7 && bg != 15
		}
	}
	return true
}
