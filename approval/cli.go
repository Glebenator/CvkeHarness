package approval

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"
)

const maxInputLineBytes = 4096

// ctrlC is the byte a raw-mode terminal delivers for Ctrl-C.
const ctrlC = 0x03

// CLIOption configures a CLIBroker.
type CLIOption func(*CLIBroker)

// WithColor overrides automatic TTY / NO_COLOR detection for card output.
func WithColor(enabled bool) CLIOption {
	return func(b *CLIBroker) {
		b.colorOverride = &enabled
	}
}

// WithClock overrides the clock used for expiry checks and formatting.
func WithClock(now func() time.Time) CLIOption {
	return func(b *CLIBroker) {
		b.clock = now
	}
}

// withInteractive overrides terminal detection on the input reader. It is
// unexported on purpose: production code cannot make a pipe, file or other
// non-terminal reader count as an operator, so non-interactive input never
// approves anything. Tests use it with in-memory readers.
func withInteractive(interactive bool) CLIOption {
	return func(b *CLIBroker) {
		b.interactiveOverride = &interactive
	}
}

// withInputFlush replaces the platform flush of pending terminal input
// (tcflush / FlushConsoleInputBuffer). Test hook.
func withInputFlush(flush func() error) CLIOption {
	return func(b *CLIBroker) {
		b.flushOverride = flush
	}
}

// withPromptActiveHook is called once a prompt accepts input, after pending
// input was discarded. Test hook.
func withPromptActiveHook(f func()) CLIOption {
	return func(b *CLIBroker) {
		b.promptActive = f
	}
}

// CLIBroker implements Broker for interactive terminal sessions using an
// injected io.Reader and io.Writer. It never references os.Stdin or os.Stdout;
// cmd/ constructs it with the process streams.
//
// Input safety:
//   - Only one prompt is on screen at a time; concurrent Decide calls queue
//     (honouring their contexts) so cards and keystrokes never interleave.
//   - Input typed before a prompt is active is discarded: once the prompt is
//     written, pending terminal input is flushed (tcflush TCIFLUSH on Linux,
//     TIOCFLUSH on macOS, FlushConsoleInputBuffer on Windows). If the flush
//     fails the request is rejected.
//   - A prompt that is cancelled leaves no read pending that could consume
//     the next prompt's keystrokes: on Linux and macOS terminal reads only
//     happen once select(2) reports input, so nothing is in flight after a
//     cancel; elsewhere a read still in flight from an earlier prompt is
//     discarded when it completes.
//   - Approval re-checks ctx and ExpiresAt immediately before it is returned.
type CLIBroker struct {
	in                  io.Reader
	out                 io.Writer
	colorOverride       *bool
	interactiveOverride *bool
	clock               func() time.Time
	width               int
	flushOverride       func() error
	promptActive        func()

	// turn serializes prompts; holding it guards port.
	turn chan struct{}
	port inputPort
}

// NewCLIBroker constructs a CLI approval broker reading from in and writing to
// out. If in is not an interactive terminal or is closed, Tier 1 and Tier 2
// requests are always rejected.
func NewCLIBroker(in io.Reader, out io.Writer, opts ...CLIOption) *CLIBroker {
	b := &CLIBroker{
		in:    in,
		out:   out,
		clock: time.Now,
		turn:  make(chan struct{}, 1),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

// Decide evaluates req under plan 2.7 tier rules and prompts the operator when
// required. Tier 0 returns Approved without prompting. Tier 1 requires the
// single key 'a' on a terminal (a complete "a" line elsewhere); Ctrl-C at
// that prompt returns Outcome Cancelled with ErrOperatorCancelled. Tier 2
// requires re-typing SalientTarget(req.Card) followed by Enter; when no
// acceptable target exists the request is rejected without reading input.
func (b *CLIBroker) Decide(ctx context.Context, req Request) (Decision, error) {
	tier := EffectiveTier(req.Card)
	reject := func(note string) Decision {
		return Decision{Outcome: Rejected, Tier: tier, Channel: "cli", Note: note}
	}

	if err := ctx.Err(); err != nil {
		return reject(""), err
	}
	if tier == Tier0 {
		return Decision{Outcome: Approved, Tier: Tier0, Channel: "cli"}, nil
	}
	if b.out == nil {
		return reject("no output writer"), nil
	}
	if b.in == nil || !b.isInputInteractive() {
		return reject("input is not a terminal"), nil
	}

	select {
	case b.turn <- struct{}{}:
	case <-ctx.Done():
		return reject(""), ctx.Err()
	}
	defer func() { <-b.turn }()

	if b.expired(req) {
		return reject("request expired"), nil
	}

	useColor := b.useColor()
	style := cardStyler{color: useColor}
	cardText := FormatCard(req, FormatOptions{Color: useColor, Now: b.now(), Width: b.outputWidth()})
	if _, err := io.WriteString(b.out, cardText); err != nil {
		return reject(""), err
	}

	var approved bool
	var err error
	if tier == Tier1 {
		approved, err = b.promptTier1(ctx, style)
	} else {
		target := SalientTarget(req.Card)
		if target == "" {
			_, _ = io.WriteString(b.out, style.redBold("Approval disabled: no unambiguous host or resource name (3 or more visible ASCII characters) is available to re-type, so this request cannot be approved from this prompt.")+"\n")
			return reject("no acceptable salient target"), nil
		}
		others := 0
		for _, t := range Targets(req.Card) {
			if t != target {
				others++
			}
		}
		approved, err = b.promptTier2(ctx, style, target, others, req.Card)
	}
	if err != nil {
		if errors.Is(err, ErrOperatorCancelled) {
			_, _ = io.WriteString(b.out, "Cancelled: the turn is stopped.\n")
			return Decision{Outcome: Cancelled, Tier: tier, Channel: "cli", Note: "operator pressed Ctrl-C"}, ErrOperatorCancelled
		}
		if errors.Is(err, errFlush) {
			return reject("cannot discard pending terminal input"), nil
		}
		if errors.Is(err, io.EOF) {
			_, _ = io.WriteString(b.out, "Rejected.\n")
			return reject("input closed"), nil
		}
		if ctx.Err() != nil {
			_, _ = io.WriteString(b.out, "\nRejected (cancelled).\n")
			return reject(""), ctx.Err()
		}
		_, _ = io.WriteString(b.out, "Rejected.\n")
		return reject(""), err
	}
	if !approved {
		_, _ = io.WriteString(b.out, "Rejected.\n")
		return reject(""), nil
	}

	// The operator's answer may arrive after the context ended or the
	// request expired; neither may turn into an approval.
	if err := ctx.Err(); err != nil {
		_, _ = io.WriteString(b.out, "Rejected (cancelled).\n")
		return reject(""), err
	}
	if b.expired(req) {
		_, _ = io.WriteString(b.out, "Rejected: request expired while waiting for input.\n")
		return reject("request expired"), nil
	}
	_, _ = io.WriteString(b.out, "Approved.\n")
	return Decision{Outcome: Approved, Tier: tier, Channel: "cli"}, nil
}

func (b *CLIBroker) promptTier1(ctx context.Context, style cardStyler) (bool, error) {
	port, raw := b.input().(keyPort)
	if f, ok := b.terminalInput(); ok && raw {
		fd := int(f.Fd())
		if oldState, err := term.MakeRaw(fd); err == nil {
			defer func() { _ = term.Restore(fd, oldState) }()
			if isTerminalWriter(b.out) && os.Getenv("TERM") != "dumb" {
				if _, err := io.WriteString(b.out, "\x1b[?2004h"); err != nil {
					return false, err
				}
				defer func() { _, _ = io.WriteString(b.out, "\x1b[?2004l") }()
			}
			if _, err := io.WriteString(b.out, style.cyanBold("Press [a] to approve once, or any other key to reject: ")); err != nil {
				return false, err
			}
			if err := b.activate(); err != nil {
				return false, err
			}
			approved, err := readTier1Key(ctx, port)
			_, _ = io.WriteString(b.out, "\r\n")
			return approved, err
		}
	}

	if _, err := io.WriteString(b.out, style.cyanBold("Type [a] and press Enter to approve once (anything else rejects): ")); err != nil {
		return false, err
	}
	if err := b.activate(); err != nil {
		return false, err
	}
	line, complete, err := b.readLine(ctx)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	if !complete {
		return false, io.EOF
	}
	return line == "a", nil
}

type keyPort interface {
	inputPort
	pending() (bool, error)
}

func readTier1Key(ctx context.Context, port keyPort) (bool, error) {
	key, err := readKeyByte(ctx, port)
	if err != nil {
		return false, err
	}
	if key == ctrlC {
		return false, ErrOperatorCancelled
	}
	approved := key == 'a'
	if key == '\x1b' {
		if err := consumeBracketedPaste(ctx, port); err != nil {
			return false, err
		}
	}
	for range maxInputLineBytes {
		pending, err := port.pending()
		if err != nil || !pending {
			return approved, err
		}
		approved = false
		next, err := readKeyByte(ctx, port)
		if err != nil {
			return false, err
		}
		if next == ctrlC {
			return false, ErrOperatorCancelled
		}
		if next == '\x1b' {
			if err := consumeBracketedPaste(ctx, port); err != nil {
				return false, err
			}
		}
	}
	return false, nil
}

func readKeyByte(ctx context.Context, port keyPort) (byte, error) {
	var one [1]byte
	_, err := port.read(ctx, one[:])
	return one[0], err
}

func consumeBracketedPaste(ctx context.Context, port keyPort) error {
	start, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	for i := range len("[200~") {
		key, err := readKeyByte(start, port)
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return nil
		}
		if err != nil || key != "[200~"[i] {
			return err
		}
	}
	paste, finish := context.WithTimeout(ctx, 2*time.Second)
	defer finish()
	const end = "\x1b[201~"
	var tail [len(end)]byte
	for {
		key, err := readKeyByte(paste, port)
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return nil
		}
		if err != nil {
			return err
		}
		copy(tail[:], tail[1:])
		tail[len(tail)-1] = key
		if string(tail[:]) == end {
			return nil
		}
	}
}

func (b *CLIBroker) promptTier2(ctx context.Context, style cardStyler, target string, others int, card EffectCard) (bool, error) {
	w := newCardWriter(b.outputWidth())
	w.line("", "  ", style.redBold("Type this name exactly and press Enter to approve once (anything else rejects):"))
	w.line("    ", "    ", style.bold(target))
	switch {
	case target == card.Operation.label():
		w.line("", "  ", style.redBold("Approving allows this operation and "+operationPaths(card)+" listed above."))
	case others == 1:
		w.line("", "  ", style.redBold("Approving also allows the 1 other target listed under Targets above."))
	case others > 1:
		w.line("", "  ", style.redBold(fmt.Sprintf("Approving also allows the %d other targets listed under Targets above.", others)))
	}
	if _, err := io.WriteString(b.out, w.b.String()+"> "); err != nil {
		return false, err
	}
	if err := b.activate(); err != nil {
		return false, err
	}
	line, complete, err := b.readLine(ctx)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	if !complete {
		// EOF before Enter: never approve a partial line.
		return false, io.EOF
	}
	return line == target, nil
}

// activate makes the prompt live: earlier reads are disowned and pending
// terminal input is discarded, so only keys typed from now on count.
func (b *CLIBroker) activate() error {
	b.input().begin()
	if err := b.flushInput(); err != nil {
		_, _ = io.WriteString(b.out, "\nCannot discard pending terminal input ("+err.Error()+").\n")
		return errFlush
	}
	if b.promptActive != nil {
		b.promptActive()
	}
	return nil
}

var errFlush = errors.New("approval: cannot discard pending terminal input")

func (b *CLIBroker) flushInput() error {
	if b.flushOverride != nil {
		return b.flushOverride()
	}
	if f, ok := b.terminalInput(); ok {
		if err := flushTerminalInput(f); err != nil {
			return fmt.Errorf("flush: %w", err)
		}
	}
	return nil
}

// input returns the broker's input port, created on first use. Callers hold
// b.turn.
func (b *CLIBroker) input() inputPort {
	if b.port == nil {
		if f, ok := b.terminalInput(); ok {
			b.port = newTerminalPort(f)
		}
		if b.port == nil {
			b.port = &asyncPort{r: b.in}
		}
	}
	return b.port
}

// terminalInput returns in as an *os.File when it is a real terminal.
func (b *CLIBroker) terminalInput() (*os.File, bool) {
	f, ok := b.in.(*os.File)
	if !ok || f == nil || !term.IsTerminal(int(f.Fd())) {
		return nil, false
	}
	return f, true
}

// readLine reads one line byte by byte. complete is false when input ended
// before a newline. Overlong lines are consumed and returned as "" so they
// can never match.
func (b *CLIBroker) readLine(ctx context.Context) (line string, complete bool, err error) {
	var buf []byte
	var one [1]byte
	tooLong := false
	port := b.input()
	for {
		n, err := port.read(ctx, one[:])
		if n > 0 {
			c := one[0]
			if c == '\n' {
				if len(buf) > 0 && buf[len(buf)-1] == '\r' {
					buf = buf[:len(buf)-1]
				}
				if tooLong {
					return "", true, nil
				}
				return string(buf), true, nil
			}
			if len(buf) < maxInputLineBytes {
				buf = append(buf, c)
			} else {
				tooLong = true
			}
		}
		if err != nil {
			return "", false, err
		}
	}
}

func (b *CLIBroker) now() time.Time {
	if b.clock != nil {
		return b.clock()
	}
	return time.Now()
}

func (b *CLIBroker) expired(req Request) bool {
	return !req.ExpiresAt.IsZero() && !b.now().Before(req.ExpiresAt)
}

func (b *CLIBroker) isInputInteractive() bool {
	if b.interactiveOverride != nil {
		return *b.interactiveOverride
	}
	_, ok := b.terminalInput()
	return ok
}

func (b *CLIBroker) outputWidth() int {
	if b.width > 0 {
		return b.width
	}
	if f, ok := b.out.(*os.File); ok && f != nil {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
			return w
		}
	}
	return defaultWidth
}

func (b *CLIBroker) useColor() bool {
	if b.colorOverride != nil {
		return *b.colorOverride
	}
	if !isTerminalWriter(b.out) {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	return true
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}
