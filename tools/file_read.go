package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	// readScanBytes bounds how far a line-range read scans into a file.
	readScanBytes = 8 << 20
	// tailScanBytes bounds the window a tail read examines at the file end.
	tailScanBytes = 1 << 20
	maxTailLines  = 5000
	maxLineNumber = 10_000_000
	binarySample  = 8192
)

type fileReadArgs struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	TailLines int    `json:"tail_lines,omitempty"`
	MaxBytes  int    `json:"max_bytes,omitempty"`
}

type fileReadTool struct{ env *readEnv }

// NewFileRead returns the file_read tool: a bounded read of one regular file
// (optionally a line range or the last N lines) through safefs. It fails
// when no valid home directory (and so no complete deny list) is available.
func NewFileRead(cfg ReadConfig) (Tool, error) {
	env, err := newReadEnv(cfg)
	if err != nil {
		return nil, err
	}
	return &fileReadTool{env: env}, nil
}

func (*fileReadTool) LocalReadOnly() bool { return true }

func (t *fileReadTool) Name() string { return "file_read" }

func (t *fileReadTool) Description() string {
	return "Read a text file with bounded output. Optionally give start_line/end_line (1-based, inclusive) " +
		"or tail_lines. Only regular files are read; directories, devices, FIFOs, sockets, binary files, " +
		"hard-linked files, kernel pseudo-files (/proc, /sys), protected or credential paths (for example " +
		"~/.ssh, ~/.aws, /etc/shadow, .env, *.pem), shell startup files (~/.bashrc, ~/.zshrc, ~/.profile) and " +
		".git internals are refused, including when reached through a symlink."
}

func (t *fileReadTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["path"],"properties":{` +
		`"path":{"type":"string","description":"Absolute path, ~/path, or a path relative to the working directory."},` +
		`"start_line":{"type":"integer","minimum":1,"description":"First line to return (1-based)."},` +
		`"end_line":{"type":"integer","minimum":1,"description":"Last line to return (inclusive)."},` +
		`"tail_lines":{"type":"integer","minimum":1,"maximum":5000,"description":"Return only the last N lines; not combinable with start_line/end_line."},` +
		`"max_bytes":{"type":"integer","minimum":1,"description":"Return at most this many bytes of file content (the global output cap still applies)."}}}`)
}

func (t *fileReadTool) parse(raw json.RawMessage) (fileReadArgs, string, error) {
	var a fileReadArgs
	if err := decodeReadArgs(raw, &a); err != nil {
		return a, "", err
	}
	p, err := t.env.absPath(a.Path)
	if err != nil {
		return a, "", err
	}
	switch {
	case a.StartLine < 0 || a.EndLine < 0 || a.TailLines < 0 || a.MaxBytes < 0:
		return a, "", errors.New("numeric arguments must be positive")
	case a.StartLine > maxLineNumber || a.EndLine > maxLineNumber:
		return a, "", fmt.Errorf("line numbers are limited to %d", maxLineNumber)
	case a.TailLines > maxTailLines:
		return a, "", fmt.Errorf("tail_lines is limited to %d", maxTailLines)
	case a.TailLines > 0 && (a.StartLine > 0 || a.EndLine > 0):
		return a, "", errors.New("tail_lines cannot be combined with start_line or end_line")
	case a.EndLine > 0 && a.StartLine > a.EndLine:
		return a, "", errors.New("end_line must not be before start_line")
	}
	return a, p, nil
}

func (t *fileReadTool) Effects(raw json.RawMessage) ([]securitypolicy.Effect, error) {
	_, p, err := t.parse(raw)
	if err != nil {
		return nil, err
	}
	return t.env.readEffects("read file", p), nil
}

// Precheck refuses a lexically protected or credential path before any
// approval is sought (see Prechecker).
func (t *fileReadTool) Precheck(raw json.RawMessage) error {
	if err := t.env.ready(); err != nil {
		return err
	}
	_, p, err := t.parse(raw)
	if err != nil {
		return err
	}
	return t.env.refuseProtected(t.Name(), p)
}

func (t *fileReadTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	return t.env.seal(t.run(ctx, raw))
}

func (t *fileReadTool) run(ctx context.Context, raw json.RawMessage) (Result, error) {
	if err := t.Precheck(raw); err != nil {
		return Result{}, err
	}
	a, p, _ := t.parse(raw)
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	f, err := t.env.fs.OpenFile(p)
	if err != nil {
		return Result{}, t.env.openError(t.Name(), p, err)
	}
	defer f.Close()
	if err := t.env.refuseResolved(t.Name(), p, f.RealPath()); err != nil {
		return Result{}, err
	}
	info, err := f.Stat()
	if err != nil {
		return Result{}, err
	}
	keep := t.env.outputBytes + maskSlack
	body, err := readWithContext(ctx, f.File, func(r ctxReader) (textRead, error) {
		if a.TailLines > 0 {
			return readTail(r, info.Size(), a.TailLines)
		}
		return readLines(r, a.StartLine, a.EndLine, keep)
	})
	if err != nil {
		return Result{}, fmt.Errorf("file_read %s: %w", f.RealPath(), err)
	}
	taint := taintLabel(t.env.pathTainter(), t.Name(), f.RealPath(), p)
	if body.binary {
		res := t.env.notice(fmt.Sprintf("%s: binary file (%d bytes); not shown", f.RealPath(), info.Size()))
		res.Taint = taint
		return res, nil
	}
	header := fmt.Sprintf("%s (%d bytes, %s)\n", f.RealPath(), info.Size(), body.span)
	// max_bytes bounds the file content; OutputBytes bounds the whole Output.
	limit := t.env.outputBytes
	if a.MaxBytes > 0 {
		limit = min(limit, len(header)+len(truncationNote)+a.MaxBytes)
	}
	res := finish(header, body.text, body.truncated, a.TailLines > 0, limit)
	res.Taint = taint
	return res, nil
}

// textRead is a bounded, already line-masked slice of a text file.
type textRead struct {
	text      string
	span      string
	truncated bool
	binary    bool
}

// Masking context: a range read keeps up to this many lines before
// start_line so a record that begins earlier (a PEM header, a YAML key) is
// masked whole; leading lines that may continue a record beginning before
// the context are withheld instead.
const (
	maskContextLines = 256
	maskContextBytes = 64 << 10
)

// maskWindow masks context+sel (lines with their newlines) line by line
// and returns the masked selection. When cut is set the window does not
// begin at the start of the file, and leading lines that may continue a
// secret begun before it are withheld behind a marker.
func maskWindow(context, sel []string, cut bool) string {
	all := make([]string, 0, len(context)+len(sel))
	all = append(all, context...)
	all = append(all, sel...)
	bare := make([]string, len(all))
	for i, l := range all {
		bare[i] = strings.TrimSuffix(l, "\n")
	}
	masked := maskLines(bare)
	withheld := 0
	if cut {
		withheld = max(0, suspectLeading(masked)-len(context))
	}
	var b strings.Builder
	if withheld > 0 {
		b.WriteString(withheldNote(withheld) + "\n")
	}
	for i := len(context) + withheld; i < len(all); i++ {
		b.WriteString(masked[i])
		if strings.HasSuffix(all[i], "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// readLines returns lines [start, end] (end 0: to EOF), masked, keeping at
// most keep bytes and scanning at most readScanBytes.
func readLines(r io.Reader, start, end, keep int) (textRead, error) {
	if start == 0 {
		start = 1
	}
	br := bufio.NewReaderSize(io.LimitReader(r, readScanBytes), 64<<10)
	sample, _ := br.Peek(binarySample)
	if looksBinary(sample) {
		return textRead{binary: true}, nil
	}
	var context, sel []string
	contextBytes, selBytes := 0, 0
	line, last, scanned := 0, 0, 0
	done := func(truncated bool) (textRead, error) {
		text := maskWindow(context, sel, start-1 > len(context))
		return textRead{text: text, span: lineSpan(start, last), truncated: truncated}, nil
	}
	for {
		s, err := br.ReadString('\n')
		scanned += len(s)
		if s != "" {
			line++
			switch {
			case line < start:
				context = append(context, s)
				contextBytes += len(s)
				for len(context) > maskContextLines || contextBytes > maskContextBytes {
					contextBytes -= len(context[0])
					context = context[1:]
				}
			case selBytes+len(s) > keep:
				// The cut lands beyond the output cap plus maskSlack, so
				// finish always drops the partial line after masking.
				sel = append(sel, s[:keep-selBytes])
				last = line
				return done(true)
			default:
				sel = append(sel, s)
				selBytes += len(s)
				last = line
			}
		}
		if end > 0 && line >= end {
			return done(false)
		}
		if err == io.EOF {
			// Hitting the scan cap rather than the real end is a cut.
			return done(scanned >= readScanBytes)
		}
		if err != nil {
			return textRead{}, err
		}
	}
}

func lineSpan(start, last int) string {
	if last < start {
		return fmt.Sprintf("no lines at or after line %d", start)
	}
	return fmt.Sprintf("lines %d-%d", start, last)
}

// readTail returns the last n lines within the final tailScanBytes. The
// whole window is masked as context, so a record that begins before the
// selected lines is masked whole; when the window starts mid-file, leading
// lines that may continue a secret from before it are withheld.
func readTail(r io.ReadSeeker, size int64, n int) (textRead, error) {
	offset := size - tailScanBytes
	if offset < 0 {
		offset = 0
	}
	if _, err := r.Seek(offset, io.SeekStart); err != nil {
		return textRead{}, err
	}
	data, err := io.ReadAll(io.LimitReader(r, tailScanBytes))
	if err != nil {
		return textRead{}, err
	}
	sample := data
	if len(sample) > binarySample {
		sample = sample[len(sample)-binarySample:]
	}
	if looksBinary(sample) {
		return textRead{binary: true}, nil
	}
	text := string(data)
	if offset > 0 {
		// Drop the partial first line of the window.
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[i+1:]
		}
	}
	lines := strings.SplitAfter(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	from := max(0, len(lines)-n)
	// Fewer than n lines fit in the scan window.
	truncated := offset > 0 && from == 0
	return textRead{
		text:      maskWindow(lines[:from], lines[from:], offset > 0),
		span:      fmt.Sprintf("last %d lines", len(lines)-from),
		truncated: truncated,
	}, nil
}
