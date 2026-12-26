// Keeps the reviewer's record of what the user said and which tools ran, apart from the model conversation.

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

type Origin string

const (
	OriginTyped     Origin = "typed"
	OriginPiped     Origin = "piped"
	OriginScheduled Origin = "scheduled"
)

const (
	maxTypedBytes      = 32 << 10
	maxTranscriptCalls = 40
	maxCallArgs        = 2 << 10
	minQuoteChars      = 4
	maskedWord         = "redacted"
)

var originLabels = map[Origin]string{
	OriginTyped:     "user",
	OriginPiped:     "piped input",
	OriginScheduled: "scheduled job",
}

type originKey struct{}

func WithOrigin(ctx context.Context, o Origin) context.Context {
	return context.WithValue(ctx, originKey{}, o)
}

func OriginFrom(ctx context.Context) Origin {
	o, _ := ctx.Value(originKey{}).(Origin)
	if _, known := originLabels[o]; !known {
		return OriginPiped
	}
	return o
}

type transcript struct{ entries []transcriptEntry }

type transcriptEntry struct {
	origin Origin
	tool   string
	text   excerpt
	status ToolStatus
}

type excerpt struct {
	head    string
	omitted int
	tail    string
}

type transcriptLine struct {
	From         string     `json:"from,omitempty"`
	Text         string     `json:"text,omitempty"`
	TextEnd      string     `json:"text_end,omitempty"`
	Call         string     `json:"call,omitempty"`
	Arguments    string     `json:"arguments,omitempty"`
	ArgumentsEnd string     `json:"arguments_end,omitempty"`
	Status       ToolStatus `json:"status,omitempty"`
	OmittedBytes int        `json:"omitted_bytes,omitempty"`
}

type omittedLine struct {
	Omitted string `json:"omitted"`
	Count   int    `json:"count"`
}

func (t *transcript) addUser(text string, o Origin) {
	t.entries = append(t.entries, transcriptEntry{origin: o, text: excerpt{head: maskValid(text)}})
}

func (t *transcript) addCall(tool, args string) {
	t.entries = append(t.entries, transcriptEntry{tool: clip(maskValid(tool), 64), text: excerpt{head: maskValid(args)}})
}

func (t *transcript) pendingCall() *transcriptEntry {
	if len(t.entries) == 0 {
		return nil
	}
	last := &t.entries[len(t.entries)-1]
	if last.origin != "" || last.status != "" {
		return nil
	}
	return last
}

func (t *transcript) finishCall(status ToolStatus) {
	if call := t.pendingCall(); call != nil {
		call.status, call.text = status, excerptOf(secrets.Mask(call.text.head), maxCallArgs)
	}
}

func (t *transcript) render(limit int) string {
	var typed, other []string
	finished := 0
	for _, e := range t.entries {
		switch {
		case e.origin == OriginTyped:
			typed = append(typed, secrets.Mask(e.text.head))
		case e.origin != "":
			other = append(other, secrets.Mask(e.text.head))
		case e.status != "":
			finished++
		}
	}
	shownTyped, shownOther := fitMessages(typed, limit), fitMessages(other, limit)
	hiddenCalls := max(0, finished-maxTranscriptCalls)
	reported := map[string]bool{}
	var b strings.Builder
	omit := func(what string, count int) {
		if !reported[what] {
			reported[what] = true
			b.WriteString(jsonLine(omittedLine{what, count}))
		}
	}
	message := func(e transcriptEntry, shown *[]*excerpt, what string) {
		x := (*shown)[0]
		*shown = (*shown)[1:]
		if x == nil {
			omit(what, countOmitted(*shown)+1)
			return
		}
		b.WriteString(jsonLine(transcriptLine{From: originLabels[e.origin], Text: x.head, TextEnd: x.tail, OmittedBytes: x.omitted}))
	}
	calls := 0
	for _, e := range t.entries {
		switch {
		case e.origin == OriginTyped:
			message(e, &shownTyped, "user messages")
		case e.origin != "":
			message(e, &shownOther, "piped or scheduled messages")
		case e.status == "":
		case calls < hiddenCalls:
			calls++
			omit("earlier tool calls", hiddenCalls)
		default:
			b.WriteString(jsonLine(transcriptLine{
				Call: e.tool, Arguments: secrets.Mask(e.text.head), ArgumentsEnd: secrets.Mask(e.text.tail),
				Status: e.status, OmittedBytes: e.text.omitted,
			}))
		}
	}
	return b.String()
}

func (t *transcript) typedContains(quote string) bool {
	quote = normalizeQuote(quote)
	if utf8.RuneCountInString(strings.TrimSpace(strings.ReplaceAll(quote, maskedWord, ""))) < minQuoteChars {
		return false
	}
	for _, e := range t.entries {
		if e.origin == OriginTyped && strings.Contains(normalizeQuote(e.text.head), quote) {
			return true
		}
	}
	return false
}

func normalizeQuote(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(maskValid(s)), " "))
}

func maskValid(s string) string { return secrets.Mask(strings.ToValidUTF8(s, "\uFFFD")) }

func fitMessages(texts []string, limit int) []*excerpt {
	shown := make([]*excerpt, len(texts))
	total := 0
	for _, text := range texts {
		total += len(text)
	}
	if total <= limit {
		for i, text := range texts {
			shown[i] = &excerpt{head: text}
		}
		return shown
	}
	room, each := limit, limit/min(2, len(texts))
	for lo, hi := 0, len(texts)-1; lo <= hi; {
		i := lo
		if lo <= len(texts)-1-hi {
			lo++
		} else {
			i = hi
			hi--
		}
		x := excerptOf(texts[i], each)
		if room -= len(x.head) + len(x.tail); room < 0 {
			break
		}
		shown[i] = &x
	}
	return shown
}

func countOmitted(shown []*excerpt) int {
	n := 0
	for _, x := range shown {
		if x == nil {
			n++
		}
	}
	return n
}

func excerptOf(s string, limit int) excerpt {
	if len(s) <= limit {
		return excerpt{head: s}
	}
	start, end := limit/2, len(s)-limit/2
	for start > 0 && !utf8.RuneStart(s[start]) {
		start--
	}
	for end < len(s) && !utf8.RuneStart(s[end]) {
		end++
	}
	return excerpt{head: s[:start], omitted: end - start, tail: s[end:]}
}

func jsonLine(v any) string {
	line, _ := encodeLine(v)
	return line
}

func encodeLine(v any) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return b.String(), err
}
