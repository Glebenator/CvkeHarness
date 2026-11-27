//go:build linux || darwin

package approval

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

// ptyPair opens a pseudo-terminal. The returned tty mimics os.Stdin: it is a
// blocking descriptor that is not registered with the Go poller, so
// SetReadDeadline does not work on it.
func ptyPair(t *testing.T) (master *os.File, tty *os.File) {
	t.Helper()
	m, s, err := pty.Open()
	if err != nil {
		t.Skipf("pty unavailable: %v", err)
	}
	fd, err := unix.Dup(int(s.Fd()))
	if err != nil {
		t.Fatalf("dup: %v", err)
	}
	tty = os.NewFile(uintptr(fd), "pty-tty")
	t.Cleanup(func() {
		_ = tty.Close()
		_ = s.Close()
		_ = m.Close()
	})
	// Drain echo so the pty never blocks on a full output queue.
	go func() { _, _ = io.Copy(io.Discard, m) }()
	return m, tty
}

func ptyTier2Request() Request {
	req := sampleTier2Request()
	req.Card.Changes = req.Card.Changes[:1]
	req.Card.Changes[0].Subject = "demo-db"
	req.Card.Effects = nil
	return req
}

func readOnlyRequest() Request {
	return Request{ID: "r", Card: EffectCard{
		Action:   "file_read",
		Confined: true,
		Target:   Target{Host: "localhost", Environment: "dev"},
		Effects:  []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
	}}
}

type decideResult struct {
	dec Decision
	err error
}

// decideOnPTY runs Decide in the background.
func decideOnPTY(t *testing.T, ctx context.Context, b *CLIBroker, req Request) <-chan decideResult {
	t.Helper()
	done := make(chan decideResult, 1)
	go func() {
		dec, err := b.Decide(ctx, req)
		done <- decideResult{dec, err}
	}()
	return done
}

func waitResult(t *testing.T, done <-chan decideResult) decideResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(5 * time.Second):
		t.Fatalf("Decide did not return (prompt input swallowed or read still pending)")
		return decideResult{}
	}
}

func waitActive(t *testing.T, active <-chan struct{}) {
	t.Helper()
	select {
	case <-active:
	case <-time.After(5 * time.Second):
		t.Fatalf("prompt never became active")
	}
}

func newPTYBroker(tty *os.File, out io.Writer, active chan struct{}) *CLIBroker {
	return NewCLIBroker(tty, out,
		WithColor(false),
		WithClock(func() time.Time { return fixedNow }),
		withPromptActiveHook(func() { active <- struct{}{} }),
	)
}

func TestPTYQueuedInputNeverApproves(t *testing.T) {
	t.Run("Tier 1 key typed before the prompt is discarded", func(t *testing.T) {
		master, tty := ptyPair(t)
		if _, err := master.WriteString("a"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond) // let the byte reach the tty input queue
		active := make(chan struct{}, 1)
		var out syncWriter
		done := decideOnPTY(t, context.Background(), newPTYBroker(tty, &out, active), sampleTier1Request())
		waitActive(t, active)
		_, _ = master.WriteString("x")
		r := waitResult(t, done)
		if r.err != nil || r.dec.Outcome != Rejected {
			t.Fatalf("queued 'a' then 'x' = (%+v, %v), want Rejected", r.dec, r.err)
		}
	})

	t.Run("Tier 2 line typed before the prompt is discarded", func(t *testing.T) {
		master, tty := ptyPair(t)
		if _, err := master.WriteString("demo-db\n"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		active := make(chan struct{}, 1)
		var out syncWriter
		done := decideOnPTY(t, context.Background(), newPTYBroker(tty, &out, active), ptyTier2Request())
		waitActive(t, active)
		_, _ = master.WriteString("wrong\n")
		r := waitResult(t, done)
		if r.err != nil || r.dec.Outcome != Rejected {
			t.Fatalf("queued target then 'wrong' = (%+v, %v), want Rejected", r.dec, r.err)
		}
	})

	t.Run("Tier 1 and Tier 2 approve on input typed after the prompt", func(t *testing.T) {
		master, tty := ptyPair(t)
		active := make(chan struct{}, 1)
		var out syncWriter
		b := newPTYBroker(tty, &out, active)

		done := decideOnPTY(t, context.Background(), b, sampleTier1Request())
		waitActive(t, active)
		_, _ = master.WriteString("a")
		if r := waitResult(t, done); r.err != nil || r.dec.Outcome != Approved {
			t.Fatalf("Tier 1 'a' after prompt = (%+v, %v), want Approved", r.dec, r.err)
		}

		done = decideOnPTY(t, context.Background(), b, ptyTier2Request())
		waitActive(t, active)
		_, _ = master.WriteString("demo-db\n")
		if r := waitResult(t, done); r.err != nil || r.dec.Outcome != Approved {
			t.Fatalf("Tier 2 target after prompt = (%+v, %v), want Approved", r.dec, r.err)
		}
		if !strings.Contains(out.String(), "press Enter") {
			t.Errorf("Tier 2 prompt does not say to press Enter:\n%s", out.String())
		}
	})
}

func TestPTYCancelledReadDoesNotLeakIntoNextPrompt(t *testing.T) {
	cancelFirst := func(t *testing.T, b *CLIBroker, active chan struct{}) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := decideOnPTY(t, ctx, b, sampleTier1Request())
		waitActive(t, active)
		cancel()
		r := waitResult(t, done)
		if !errors.Is(r.err, context.Canceled) || r.dec.Outcome != Rejected {
			t.Fatalf("cancelled prompt = (%+v, %v), want Rejected + context.Canceled", r.dec, r.err)
		}
	}

	t.Run("next prompt receives its first key", func(t *testing.T) {
		master, tty := ptyPair(t)
		active := make(chan struct{}, 1)
		var out syncWriter
		b := newPTYBroker(tty, &out, active)
		cancelFirst(t, b, active)
		assertCanonical(t, tty)

		done := decideOnPTY(t, context.Background(), b, sampleTier1Request())
		waitActive(t, active)
		_, _ = master.WriteString("a")
		if r := waitResult(t, done); r.err != nil || r.dec.Outcome != Approved {
			t.Fatalf("second prompt = (%+v, %v), want Approved on its first key", r.dec, r.err)
		}
	})

	t.Run("late key after cancel is discarded", func(t *testing.T) {
		master, tty := ptyPair(t)
		active := make(chan struct{}, 1)
		var out syncWriter
		b := newPTYBroker(tty, &out, active)
		cancelFirst(t, b, active)
		_, _ = master.WriteString("a") // late key for the cancelled prompt
		time.Sleep(50 * time.Millisecond)

		done := decideOnPTY(t, context.Background(), b, sampleTier1Request())
		waitActive(t, active)
		_, _ = master.WriteString("n")
		if r := waitResult(t, done); r.err != nil || r.dec.Outcome != Rejected {
			t.Fatalf("second prompt = (%+v, %v), want Rejected ('a' was meant for the cancelled prompt)", r.dec, r.err)
		}
	})
}

func TestPTYTier0NeverReads(t *testing.T) {
	master, tty := ptyPair(t)
	_, _ = master.WriteString("a")
	var out syncWriter
	b := NewCLIBroker(tty, &out, WithColor(false))
	dec, err := b.Decide(context.Background(), readOnlyRequest())
	if err != nil || dec.Outcome != Approved || dec.Tier != Tier0 || out.String() != "" {
		t.Fatalf("Tier 0 = (%+v, %v, %q), want silent Approved", dec, err, out.String())
	}
}

// assertCanonical fails if tty was left in raw mode.
func assertCanonical(t *testing.T, tty *os.File) {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(tty.Fd()), ioctlGetTermios)
	if err != nil {
		t.Fatalf("get termios: %v", err)
	}
	if tio.Lflag&unix.ICANON == 0 || tio.Lflag&unix.ECHO == 0 {
		t.Fatalf("terminal left in raw mode after a cancelled prompt (lflag=%#x)", tio.Lflag)
	}
}

func TestPTYTier1CtrlCCancelsTheTurn(t *testing.T) {
	master, tty := ptyPair(t)
	active := make(chan struct{}, 1)
	var out syncWriter
	done := decideOnPTY(t, context.Background(), newPTYBroker(tty, &out, active), sampleTier1Request())
	waitActive(t, active)
	if _, err := master.Write([]byte{0x03}); err != nil {
		t.Fatal(err)
	}
	r := waitResult(t, done)
	if r.dec.Outcome != Cancelled || !errors.Is(r.err, ErrOperatorCancelled) {
		t.Fatalf("Ctrl-C = (%+v, %v), want Cancelled and ErrOperatorCancelled", r.dec, r.err)
	}
	if !strings.Contains(out.String(), "Cancelled") {
		t.Errorf("no cancellation notice: %q", out.String())
	}
}

func TestPTYTier1RejectsSplitBracketedPaste(t *testing.T) {
	master, tty := ptyPair(t)
	active := make(chan struct{}, 1)
	var out syncWriter
	b := newPTYBroker(tty, &out, active)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := decideOnPTY(t, ctx, b, sampleTier1Request())
	waitActive(t, active)
	if _, err := master.WriteString("\x1b[200~"); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		t.Fatalf("prompt returned before the paste closed: %+v", r)
	case <-time.After(70 * time.Millisecond):
	}
	if _, err := master.WriteString("a\x1b[201~"); err != nil {
		t.Fatal(err)
	}
	if r := waitResult(t, done); r.err != nil || r.dec.Outcome != Rejected {
		t.Fatalf("bracketed paste = (%+v, %v), want Rejected", r.dec, r.err)
	}
	done = decideOnPTY(t, ctx, b, sampleTier1Request())
	waitActive(t, active)
	if _, err := master.WriteString("a"); err != nil {
		t.Fatal(err)
	}
	if r := waitResult(t, done); r.err != nil || r.dec.Outcome != Approved {
		t.Fatalf("next key = (%+v, %v), want Approved", r.dec, r.err)
	}
}
