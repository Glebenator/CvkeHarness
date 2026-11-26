package shell

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

// captureMargin is how far beyond the model-facing limit each stream is
// captured, so masking sees complete lines past the clip point.
const captureMargin = 4096

// noteReserve keeps room in the limit for the trailing notes.
const noteReserve = 256

func (x *Execution) output(r *proc.Result, limit int, timeout time.Duration) Output {
	exit := r.ExitCode()
	codes := make([]int, len(r.Stages))
	for i, st := range r.Stages {
		codes[i] = st.ExitCode
	}
	var header strings.Builder
	if !x.Confined() {
		header.WriteString("UNCONFINED\n")
	}
	fmt.Fprintf(&header, "Exit status %d", exit)
	if len(codes) > 1 {
		parts := make([]string, len(codes))
		for i, c := range codes {
			parts[i] = fmt.Sprint(c)
		}
		fmt.Fprintf(&header, " (pipeline stage statuses: %s)", strings.Join(parts, ", "))
	}
	header.WriteByte('\n')

	budget := max(limit-header.Len()-noteReserve, 0)
	stdout, outOmitted := clipStream(r.Stdout, r.StdoutTotal, r.StdoutTruncated, budget)
	var body strings.Builder
	body.WriteString(stdout)
	errOmitted := int64(0)
	if r.StderrTotal > 0 {
		const label = "stderr:\n"
		if body.Len() > 0 && !strings.HasSuffix(stdout, "\n") {
			body.WriteByte('\n')
		}
		stderr, omitted := clipStream(r.Stderr, r.StderrTotal, r.StderrTruncated, max(budget-body.Len()-len(label), 0))
		errOmitted = omitted
		if stderr != "" || omitted == 0 {
			body.WriteString(label)
			body.WriteString(stderr)
		}
	}

	var notes []string
	if omitted := outOmitted + errOmitted; omitted > 0 {
		notes = append(notes, fmt.Sprintf("[output truncated: %d bytes omitted (stdout %d, stderr %d)]", omitted, outOmitted, errOmitted))
	}
	if x.ordinaryExit(exit) && !r.TimedOut && !r.Canceled {
		notes = append(notes, "[grep exit status 1: no lines matched; this is an answer, not an error]")
	}
	switch {
	case r.TimedOut:
		notes = append(notes, fmt.Sprintf("[timed out after %s; every stage was killed]", timeout))
	case r.Canceled:
		notes = append(notes, "[canceled; every stage was killed]")
	}
	for i, st := range r.Stages {
		if st.Signal != "" && st.Signal != "broken pipe" && !r.TimedOut && !r.Canceled {
			notes = append(notes, fmt.Sprintf("[stage %d was killed by signal: %s]", i+1, st.Signal))
		}
		if errors.Is(st.Err, exec.ErrWaitDelay) {
			notes = append(notes, fmt.Sprintf("[stage %d: a background process kept the output open; output may be incomplete]", i+1))
		}
		if st.Cleanup != nil {
			notes = append(notes, fmt.Sprintf("[stage %d: process group cleanup: %s]", i+1, secrets.Mask(st.Cleanup.Error())))
		}
	}
	text := header.String() + body.String()
	if len(notes) > 0 {
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += strings.Join(notes, "\n") + "\n"
	}
	truncated := outOmitted+errOmitted > 0
	if len(text) > limit {
		// Everything here is already masked, so a hard clip is safe.
		text, truncated = clipRunes(text, limit), true
	}
	taint := "shell:localhost"
	if x.assessment.Host != "localhost" {
		taint = "shell:ssh:" + secrets.Mask(x.assessment.Host)
	}
	return Output{
		Text: text, Truncated: truncated, Taint: taint, Confined: x.Confined(),
		ExitCode: exit, StageExitCodes: codes,
	}
}

// clipStream returns the masked part of one captured stream that fits in
// budget bytes and how many bytes of the stream it leaves out (counting
// the uncaptured tail). The capture is masked before it is clipped. When the
// capture itself was cut off, its final partial line is dropped first (a
// secret may straddle the capture boundary). The kept text ends on a line
// boundary where one exists, and a trailing PEM block whose END line was
// clipped away is dropped.
func clipStream(data []byte, total int64, captureClipped bool, budget int) (string, int64) {
	d := data
	if captureClipped {
		if i := bytes.LastIndexByte(d, '\n'); i >= 0 {
			d = d[:i+1]
		} else if i := bytes.LastIndexAny(d, " \t"); i >= 0 {
			d = d[:i+1]
		} else {
			d = nil
		}
	}
	masked := secrets.Mask(strings.ToValidUTF8(string(d), "�"))
	shown := masked
	if len(shown) > budget {
		cut := strings.LastIndexByte(shown[:budget], '\n') + 1
		if cut == 0 {
			cut = len(clipRunes(shown, budget))
		}
		shown = shown[:cut]
	}
	shown = dropOpenPEM(shown)
	omitted := total - int64(len(d)) + int64(len(masked)-len(shown))
	return shown, max(omitted, 0)
}

// dropOpenPEM removes a trailing "-----BEGIN ...-----" block that has no
// END line after it, from the start of its BEGIN line.
func dropOpenPEM(s string) string {
	i := strings.LastIndex(s, "-----BEGIN ")
	if i < 0 || strings.Contains(s[i:], "-----END ") {
		return s
	}
	return s[:strings.LastIndexByte(s[:i], '\n')+1]
}

func clipRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
