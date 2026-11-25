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
// (optionally a line range or the last N lines) through safefs.
func NewFileRead(cfg ReadConfig) Tool { return &fileReadTool{env: newReadEnv(cfg)} }

func (t *fileReadTool) Name() string { return "file_read" }

func (t *fileReadTool) Description() string {
	return "Read a text file with bounded output. Optionally give start_line/end_line (1-based, inclusive) " +
		"or tail_lines. Only regular files are read; directories, devices, FIFOs, sockets, binary files, " +
		"hard-linked files and protected or credential paths (for example ~/.ssh, ~/.aws, /etc/shadow, .env, " +
		"*.pem) are refused, including when reached through a symlink."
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

func (t *fileReadTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	a, p, err := t.parse(raw)
	if err != nil {
		return Result{}, err
	}
	f, err := t.env.fs.OpenFile(p)
	if err != nil {
		return Result{}, fmt.Errorf("file_read refused: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Result{}, err
	}
	keep := t.env.outputBytes + maskSlack
	var body textRead
	if a.TailLines > 0 {
		body, err = readTail(f, info.Size(), a.TailLines, keep)
	} else {
		body, err = readLines(f, a.StartLine, a.EndLine, keep)
	}
	if err != nil {
		return Result{}, fmt.Errorf("file_read %s: %w", f.RealPath(), err)
	}
	if body.binary {
		return Result{Output: fmt.Sprintf("%s: binary file (%d bytes); not shown", f.RealPath(), info.Size())}, nil
	}
	header := fmt.Sprintf("%s (%d bytes, %s)\n", f.RealPath(), info.Size(), body.span)
	// max_bytes bounds the file content; OutputBytes bounds the whole Output.
	limit := t.env.outputBytes
	if a.MaxBytes > 0 {
		limit = min(limit, len(header)+len(truncationNote)+a.MaxBytes)
	}
	return finish(header, body.text, body.truncated, a.TailLines > 0, limit), nil
}

// textRead is a bounded slice of a text file.
type textRead struct {
	text      string
	span      string
	truncated bool
	binary    bool
}

// readLines returns lines [start, end] (end 0: to EOF), keeping at most keep
// bytes and scanning at most readScanBytes.
func readLines(r io.Reader, start, end, keep int) (textRead, error) {
	if start == 0 {
		start = 1
	}
	br := bufio.NewReaderSize(io.LimitReader(r, readScanBytes), 64<<10)
	sample, _ := br.Peek(binarySample)
	if looksBinary(sample) {
		return textRead{binary: true}, nil
	}
	var out strings.Builder
	line, last, scanned := 0, 0, 0
	for {
		s, err := br.ReadString('\n')
		scanned += len(s)
		if s != "" {
			line++
			if line >= start {
				if out.Len()+len(s) > keep {
					out.WriteString(s[:keep-out.Len()])
					return textRead{text: out.String(), span: lineSpan(start, line), truncated: true}, nil
				}
				out.WriteString(s)
				last = line
			}
		}
		if end > 0 && line >= end {
			return textRead{text: out.String(), span: lineSpan(start, last)}, nil
		}
		if err == io.EOF {
			// Hitting the scan cap rather than the real end is a cut.
			cut := scanned >= readScanBytes
			return textRead{text: out.String(), span: lineSpan(start, last), truncated: cut}, nil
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

// readTail returns the last n lines within the final tailScanBytes.
func readTail(r io.ReadSeeker, size int64, n, keep int) (textRead, error) {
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
	truncated := false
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
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	} else if offset > 0 {
		truncated = true // fewer than n lines fit in the scan window
	}
	text = strings.Join(lines, "")
	if len(text) > keep {
		// Keep the end: the most recent lines matter most in a tail.
		text, truncated = text[len(text)-keep:], true
	}
	return textRead{text: text, span: fmt.Sprintf("last %d lines", len(lines)), truncated: truncated}, nil
}
