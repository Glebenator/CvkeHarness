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

// CLIOption configures a CLIBroker.
type CLIOption func(*CLIBroker)

// WithColor overrides automatic TTY / NO_COLOR detection for card output.
func WithColor(enabled bool) CLIOption {
	return func(b *CLIBroker) {
		b.colorOverride = &enabled
	}
}

// WithInteractive overrides automatic terminal detection on the input reader.
// Production callers should not pass this option so piped or redirected input
// is always rejected; tests pass WithInteractive(true) with an injected reader.
func WithInteractive(interactive bool) CLIOption {
	return func(b *CLIBroker) {
		b.interactiveOverride = &interactive
	}
}

// WithClock overrides the clock used for expiry checks and formatting.
func WithClock(now func() time.Time) CLIOption {
	return func(b *CLIBroker) {
		b.clock = now
	}
}

// CLIBroker implements Broker for interactive terminal sessions using an
// injected io.Reader and io.Writer. It never references os.Stdin or os.Stdout;
// cmd/ constructs it with the process streams.
type CLIBroker struct {
	in                  io.Reader
	out                 io.Writer
	colorOverride       *bool
	interactiveOverride *bool
	clock               func() time.Time
}

// NewCLIBroker constructs a CLI approval broker reading from in and writing to
// out. If in is not an interactive terminal (unless overridden for tests) or
// is closed, Tier 1 and Tier 2 requests are always rejected.
func NewCLIBroker(in io.Reader, out io.Writer, opts ...CLIOption) *CLIBroker {
	b := &CLIBroker{
		in:    in,
		out:   out,
		clock: time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

// Decide evaluates req under plan 2.7 tier rules and prompts the operator when
// required. Tier 0 returns Approved without prompting. Tier 1 requires a
// single-key 'a'. Tier 2 requires exact re-typing of SalientTarget(req.Card).
func (b *CLIBroker) Decide(ctx context.Context, req Request) (Decision, error) {
	tier := EffectiveTier(req.Card)

	if err := ctx.Err(); err != nil {
		return Decision{Outcome: Rejected, Tier: tier, Channel: "cli"}, err
	}

	if tier == Tier0 {
		return Decision{Outcome: Approved, Tier: Tier0, Channel: "cli"}, nil
	}

	if b.out == nil {
		return Decision{Outcome: Rejected, Tier: tier, Channel: "cli", Note: "no output writer"}, nil
	}
	if b.in == nil || !b.isInputInteractive() {
		return Decision{Outcome: Rejected, Tier: tier, Channel: "cli", Note: "input is not a terminal"}, nil
	}

	now := b.now()
	if !req.ExpiresAt.IsZero() && !now.Before(req.ExpiresAt) {
		return Decision{Outcome: Rejected, Tier: tier, Channel: "cli", Note: "request expired"}, nil
	}

	useColor := b.useColor()
	cardText := FormatCard(req, FormatOptions{Color: useColor, Now: now})
	if _, err := io.WriteString(b.out, cardText); err != nil {
		return Decision{Outcome: Rejected, Tier: tier, Channel: "cli"}, err
	}

	style := cardStyler{color: useColor}

	switch tier {
	case Tier1:
		prompt := style.cyanBold("Press [a] to approve once, or any other key to reject: ")
		if _, err := io.WriteString(b.out, prompt); err != nil {
			return Decision{Outcome: Rejected, Tier: Tier1, Channel: "cli"}, err
		}
		approved, err := b.readTier1Key(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) {
				_, _ = io.WriteString(b.out, "Rejected.\n")
				return Decision{Outcome: Rejected, Tier: Tier1, Channel: "cli"}, nil
			}
			return Decision{Outcome: Rejected, Tier: Tier1, Channel: "cli"}, err
		}
		if approved {
			_, _ = io.WriteString(b.out, "Approved.\n")
			return Decision{Outcome: Approved, Tier: Tier1, Channel: "cli"}, nil
		}
		_, _ = io.WriteString(b.out, "Rejected.\n")
		return Decision{Outcome: Rejected, Tier: Tier1, Channel: "cli"}, nil

	default: // Tier2
		target := SalientTarget(req.Card)
		if target == "" {
			_, _ = io.WriteString(b.out, "Approval disabled: no salient target available to confirm.\n")
			return Decision{Outcome: Rejected, Tier: Tier2, Channel: "cli", Note: "missing salient target"}, nil
		}
		prompt := style.redBold(fmt.Sprintf("Type \"%s\" to approve once (anything else rejects): ", target))
		if _, err := io.WriteString(b.out, prompt); err != nil {
			return Decision{Outcome: Rejected, Tier: Tier2, Channel: "cli"}, err
		}
		line, tooLong, err := b.readLine(ctx)
		if err != nil && !errors.Is(err, io.EOF) {
			return Decision{Outcome: Rejected, Tier: Tier2, Channel: "cli"}, err
		}
		if !tooLong && line == target {
			_, _ = io.WriteString(b.out, "Approved.\n")
			return Decision{Outcome: Approved, Tier: Tier2, Channel: "cli"}, nil
		}
		_, _ = io.WriteString(b.out, "Rejected.\n")
		return Decision{Outcome: Rejected, Tier: Tier2, Channel: "cli"}, nil
	}
}

func (b *CLIBroker) now() time.Time {
	if b.clock != nil {
		return b.clock()
	}
	return time.Now()
}

func (b *CLIBroker) isInputInteractive() bool {
	if b.interactiveOverride != nil {
		return *b.interactiveOverride
	}
	return isTerminalReader(b.in)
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

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func (b *CLIBroker) readTier1Key(ctx context.Context) (bool, error) {
	if f, ok := b.in.(*os.File); ok && f != nil && term.IsTerminal(int(f.Fd())) {
		fd := int(f.Fd())
		oldState, err := term.MakeRaw(fd)
		if err == nil {
			defer func() { _ = term.Restore(fd, oldState) }()
			return readRawKeyA(ctx, f)
		}
	}

	line, tooLong, err := b.readLine(ctx)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	if errors.Is(err, io.EOF) && line == "" {
		return false, io.EOF
	}
	return !tooLong && line == "a", nil
}

func readRawKeyA(ctx context.Context, f *os.File) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	type rawResult struct {
		n   int
		b0  byte
		err error
	}
	ch := make(chan rawResult, 1)
	go func() {
		var buf [8]byte
		n, err := f.Read(buf[:])
		var b0 byte
		if n > 0 {
			b0 = buf[0]
		}
		ch <- rawResult{n: n, b0: b0, err: err}
	}()

	select {
	case <-ctx.Done():
		_ = f.SetReadDeadline(time.Now())
		return false, ctx.Err()
	case res := <-ch:
		if res.err != nil {
			return false, res.err
		}
		return res.n == 1 && res.b0 == 'a', nil
	}
}

type deadlineSetter interface {
	SetReadDeadline(time.Time) error
}

func (b *CLIBroker) readLine(ctx context.Context) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	type lineResult struct {
		line    string
		tooLong bool
		err     error
	}
	ch := make(chan lineResult, 1)
	go func() {
		line, tooLong, err := readBoundedLine(b.in, maxInputLineBytes)
		ch <- lineResult{line: line, tooLong: tooLong, err: err}
	}()

	select {
	case <-ctx.Done():
		if ds, ok := b.in.(deadlineSetter); ok {
			_ = ds.SetReadDeadline(time.Now())
		}
		return "", false, ctx.Err()
	case res := <-ch:
		return res.line, res.tooLong, res.err
	}
}

// readBoundedLine reads one line from r byte-by-byte without over-buffering so
// consecutive prompts sharing one io.Reader do not lose buffered bytes.
func readBoundedLine(r io.Reader, limit int) (string, bool, error) {
	var buf []byte
	var one [1]byte
	tooLong := false

	for {
		n, err := r.Read(one[:])
		if n > 0 {
			c := one[0]
			if c == '\n' {
				break
			}
			if len(buf) < limit {
				buf = append(buf, c)
			} else {
				tooLong = true
			}
		}
		if err != nil {
			if len(buf) > 0 && buf[len(buf)-1] == '\r' {
				buf = buf[:len(buf)-1]
			}
			return string(buf), tooLong, err
		}
	}

	if len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf = buf[:len(buf)-1]
	}
	return string(buf), tooLong, nil
}
