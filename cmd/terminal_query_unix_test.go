//go:build unix

package cmd

import (
	"strings"
	"testing"
)

const (
	backgroundQuery = "\x1b]11;?"
	cursorQuery     = "\x1b[6n"
)

// TestNonTUICommandsNeverQueryTheTerminal runs ordinary commands on a pty
// that advertises a normal TERM and never answers. Before the Bubble Tea
// init was removed, every command wrote a background-colour and a
// cursor-position query before dispatch and then waited five seconds for a
// reply. Now nothing may precede the command's own output, and a command
// that wrote no query has nothing to wait for.
func TestNonTUICommandsNeverQueryTheTerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("starts child processes on a pseudo-terminal")
	}
	setupCmdHome(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"version"}, "cvkeharness "},
		{[]string{"policy", "ack"}, "cvkeharness"},
		{[]string{"jobs", "list"}, "No jobs"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			s := startPTY(t, []string{"TERM=xterm-256color", "NO_COLOR", "COLORFGBG"}, tc.args...)
			s.exitCode()
			<-s.done
			out := s.output()
			if strings.Contains(out, backgroundQuery) || strings.Contains(out, cursorQuery) {
				t.Fatalf("%v queried the terminal: %q", tc.args, out)
			}
			if strings.HasPrefix(out, "\x1b") {
				t.Fatalf("%v wrote an escape sequence before its own output: %q", tc.args, out)
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("%v output %q does not contain %q", tc.args, out, tc.want)
			}
		})
	}
}

// TestTUIStartsOnASilentTerminal: the TUI is the one command that asks the
// terminal for its background, once, and a terminal that never answers
// only delays start-up by the bounded wait.
func TestTUIStartsOnASilentTerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a child process on a pseudo-terminal")
	}
	setupCmdHome(t)
	s := startPTY(t, []string{"TERM=xterm-256color", "NO_COLOR", "COLORFGBG"}, "tui")
	s.waitFor("Choose your model provider", 1)
	if n := strings.Count(s.output(), backgroundQuery); n != 1 {
		t.Fatalf("tui sent %d background queries, want 1: %q", n, s.output())
	}
	s.send("\x03")
	if code := s.exitCode(); code != 0 {
		t.Fatalf("tui exited %d: %q", code, s.output())
	}
}
