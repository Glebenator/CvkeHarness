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
	OriginApprove   Origin = "approve"
)

const (
	maxTypedBytes      = 32 << 10
	maxTranscriptCalls = 40
	maxCallArgs        = 2 << 10
	minQuoteChars      = 4
	maskMark           = "\x00"
)

var markMasked = strings.NewReplacer(
	"\x00", "\uFFFD", `"redacted"`, maskMark, "redacted", maskMark,
	`\u0026`, "&", `\u003c`, "<", `\u003e`, ">", `\u2028`, " ", `\u2029`, " ",
)

var originLabels = map[Origin]string{
	OriginTyped:     "user",
	OriginPiped:     "piped input",
	OriginScheduled: "scheduled job",
	OriginApprove:   "/approve command",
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
	var b strings.Builder
	message := func(e transcriptEntry, shown []*excerpt, at *int, what string) {
		i := *at
		*at++
		x := shown[i]
		if x == nil {
			if i == 0 || shown[i-1] != nil {
				b.WriteString(jsonLine(omittedLine{what, leadingGaps(shown[i:])}))
			}
			return
		}
		b.WriteString(jsonLine(transcriptLine{From: originLabels[e.origin], Text: x.head, TextEnd: x.tail, OmittedBytes: x.omitted}))
	}
	calls, atTyped, atOther := 0, 0, 0
	for _, e := range t.entries {
		switch {
		case e.origin == OriginTyped:
			message(e, shownTyped, &atTyped, "user messages")
		case e.origin != "":
			message(e, shownOther, &atOther, "messages the user did not type")
		case e.status == "":
		case calls < hiddenCalls:
			if calls == 0 {
				b.WriteString(jsonLine(omittedLine{"earlier tool calls", hiddenCalls}))
			}
			calls++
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
	if utf8.RuneCountInString(collapseSpace(strings.ReplaceAll(quote, maskMark, ""))) < minQuoteChars {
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
	return collapseSpace(markMasked.Replace(strings.ToLower(maskValid(s))))
}

func collapseSpace(s string) string { return strings.Join(strings.Fields(s), " ") }

func maskValid(s string) string { return secrets.Mask(strings.ToValidUTF8(s, "\uFFFD")) }

func fitMessages(texts []string, limit int) []*excerpt {
	shown := make([]*excerpt, len(texts))
	if len(texts) == 0 {
		return shown
	}
	room := limit
	keep := func(i, most int) {
		x := excerptOf(texts[i], most)
		shown[i] = &x
		room -= len(x.head) + len(x.tail)
	}
	last := len(texts) - 1
	if last == 0 {
		keep(0, limit)
		return shown
	}
	keep(0, max(limit/2, limit-len(texts[last])))
	keep(last, room)
	if shown[0].omitted > 0 || shown[last].omitted > 0 {
		return shown
	}
	for i := last - 1; i > 0; i-- {
		if len(texts[i]) <= room {
			keep(i, room)
		}
	}
	return shown
}

func leadingGaps(shown []*excerpt) int {
	for i, x := range shown {
		if x != nil {
			return i
		}
	}
	return len(shown)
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
	return excerpt{head: strings.Clone(s[:start]), omitted: end - start, tail: strings.Clone(s[end:])}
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
