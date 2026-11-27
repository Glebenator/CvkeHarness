//go:build linux || darwin

package tui

import (
	"io"
	"os"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

const wantQuery = "\x1b]11;?\x1b\\\x1b[6n"

type detectResult struct{ dark, answered bool }

// startDetect opens a pty pair, runs the query against the slave with the
// given timeout and returns the master and the eventual result.
func startDetect(t *testing.T, timeout time.Duration) (*os.File, <-chan detectResult, *unix.Termios, *os.File) {
	t.Helper()
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("COLORFGBG", "")
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("pty unavailable: %v", err)
	}
	t.Cleanup(func() { _ = master.Close(); _ = slave.Close() })
	before, err := unix.IoctlGetTermios(int(slave.Fd()), ioctlGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	res := make(chan detectResult, 1)
	go func() {
		d, a := detectBackground(slave, slave, timeout, false)
		res <- detectResult{d, a}
	}()
	got := make([]byte, len(wantQuery))
	if _, err := io.ReadFull(master, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != wantQuery {
		t.Fatalf("query = %q, want %q", got, wantQuery)
	}
	return master, res, before, slave
}

func assertRestored(t *testing.T, slave *os.File, before *unix.Termios) {
	t.Helper()
	after, err := unix.IoctlGetTermios(int(slave.Fd()), ioctlGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	if after.Lflag != before.Lflag || after.Iflag != before.Iflag || after.Oflag != before.Oflag {
		t.Fatalf("terminal mode not restored: before %+v after %+v", before, after)
	}
}

func TestDetectBackgroundReadsAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		reply string
		dark  bool
	}{
		"light ST":  {"\x1b]11;rgb:ffff/ffff/ffff\x1b\\\x1b[5;1R", false},
		"dark BEL":  {"\x1b]11;rgb:1e1e/1e1e/2e2e\a\x1b[12;40R", true},
		"short hex": {"\x1b]11;rgb:f/f/e\x1b\\\x1b[1;1R", false},
	} {
		t.Run(name, func(t *testing.T) {
			master, res, before, slave := startDetect(t, time.Hour)
			if _, err := io.WriteString(master, tc.reply); err != nil {
				t.Fatal(err)
			}
			r := <-res
			if !r.answered || r.dark != tc.dark {
				t.Fatalf("got %+v, want answered dark=%v", r, tc.dark)
			}
			assertRestored(t, slave, before)
		})
	}
}

// TestDetectBackgroundEndsOnCursorReport: a terminal without OSC 11 support
// answers only the cursor request, which ends the wait at once. The timeout
// is an hour, so a wait for it would hang the test instead of passing.
func TestDetectBackgroundEndsOnCursorReport(t *testing.T) {
	master, res, before, slave := startDetect(t, time.Hour)
	if _, err := io.WriteString(master, "\x1b[3;7R"); err != nil {
		t.Fatal(err)
	}
	if r := <-res; r.answered || !r.dark {
		t.Fatalf("got %+v, want unanswered dark default", r)
	}
	assertRestored(t, slave, before)
}

// TestDetectBackgroundBoundsSilentTerminal: a terminal that never answers
// cannot hold start-up beyond the bound.
func TestDetectBackgroundBoundsSilentTerminal(t *testing.T) {
	_, res, before, slave := startDetect(t, 20*time.Millisecond)
	if r := <-res; r.answered || !r.dark {
		t.Fatalf("got %+v, want unanswered dark default", r)
	}
	assertRestored(t, slave, before)
}

func TestDetectBackgroundSkipsDumbAndMultiplexers(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("pty unavailable: %v", err)
	}
	defer master.Close()
	defer slave.Close()
	for _, term := range []string{"dumb", "screen-256color", "tmux-256color"} {
		t.Setenv("TERM", term)
		t.Setenv("COLORFGBG", "0;15")
		if dark, answered := detectBackground(slave, slave, time.Hour, false); answered || dark {
			t.Fatalf("TERM=%s: dark=%v answered=%v, want COLORFGBG light without a query", term, dark, answered)
		}
	}
	mfd := int(master.Fd())
	if err := unix.SetNonblock(mfd, true); err != nil {
		t.Fatal(err)
	}
	if n, _ := unix.Read(mfd, make([]byte, 64)); n > 0 {
		t.Fatalf("queried a terminal that cannot answer")
	}
}

func TestParseBackgroundReply(t *testing.T) {
	for in, want := range map[string][2]bool{
		"\x1b]11;rgb:0000/0000/0000\x1b\\": {true, true},
		"\x1b]11;rgb:ffff/ffff/ffff\a":     {false, true},
		"\x1b]11;rgba:ff/ff/ff/ff\a":       {false, true},
		"\x1b]11;rgb:7f7f/7f7f/7f7f\a":     {true, true},
		"\x1b[3;1R":                        {false, false},
		"\x1b]11;rgb:zz/00/00\a":           {false, false},
		"\x1b]11;rgb:ffff/ffff/ffff":       {false, false},
		"\x1b]11;rgb:fffff/0/0\a":          {false, false},
	} {
		dark, ok := parseBackgroundReply(in)
		if dark != want[0] || ok != want[1] {
			t.Errorf("parse(%q) = %v,%v want %v,%v", in, dark, ok, want[0], want[1])
		}
	}
	for in, want := range map[string]int{"\x1b[1;2R": 6, "x\x1b[10;20Ry": 9, "\x1b[;1R": -1, "\x1b[1R": -1, "\x1b]11;": -1} {
		if got := cursorReportEnd([]byte(in)); got != want {
			t.Errorf("cursorReportEnd(%q) = %d want %d", in, got, want)
		}
	}
	for in, want := range map[string]bool{"": true, "15;0": true, "0;15": false, "0;7": false, "garbage": true} {
		if got := fallbackDark(in); got != want {
			t.Errorf("fallbackDark(%q) = %v want %v", in, got, want)
		}
	}
}
