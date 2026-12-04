// Compares the masker with a vendored copy of the eebd7a1 masker, from before the secret-reference exception, on structured inputs.

package secrets

import (
	"errors"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

var (
	baselineTail    = regexp.MustCompile(`^REDACTED["']?[ \t\r\n]*$`)
	referenceShape  = regexp.MustCompile("^(?:env|file|keychain|exec)://[^\\s\"'`;,\\\\]+$")
	structuredParts = []string{
		"api_key", "password", "token", `"api_key"`, `'token'`, "--password", "value", "name", "model",
		": ", ":", "=", " = ", ":\t",
		`"`, `'`, "{", "[", "}", "]", ",", ", ",
		"|-", ">-", "|", ">+", " # note",
		"\n", "\r\n", "\n  ", "\n    ", "\n- ", "- ", " ", "\t",
		"env://", "file://", "keychain://", "exec://", "env://X", "exec:///bin/helper",
		"?token=", "?token:", "&", ";", "#", `\`, "@", "X", "REDACTED", "hunter2",
	}
	structuredEndings = [][]string{
		{"\napi_key", " token", "\n  \"password\"", " 'secret'", "\n- api_key", "{api_key", "[token", "\nvalue", "xapi_key", " --token"},
		{": ", "=", ":", " = ", ":\n  ", ":\r\n  ", ":\n- ", ": # note\n  ", ": |-\n  ", ": >-\r\n  ", ": |- \n  ", ": |\n  ", ": |2-\n  ", ": |- # note\n  ", ": |-\n\n  "},
		{"%s", "%s", "%s", `"%s"`, `"%s"`, `'%s'`, `'%s'`, `"%s`, `'%s`, `%s"`, `"'%s'"`, "[%s]", "{%s}", "%s,", "x%s"},
		{"env://", "file://", "keychain://", "exec://", "ENV://", ""},
		{"X", "hunter2", "x?token=hunter2", "x?token:hunter2", "x?a=1&token=hunter2", "x?token=", "x?token=env://hunter2", "x]hunter2", "x}", "x,hunter2", "x;hunter2", `x\hunter2`, "x hunter2", "x#hunter2", "REDACTED"},
		{"", "", "\n", " \t", "\r\n", "\n\n  \n", " hunter2", "\nnext: ok", "\n  hunter2", ", password: hunter2", " # hunter2"},
	}
)

func TestMaskMatchesBaselineExceptEndOfInputReference(t *testing.T) {
	r := rand.New(rand.NewPCG(2026, 12))
	kept := 0
	for range 50000 {
		var ending []byte
		if r.IntN(2) == 0 {
			ending = randomBytes(r, len(structuredEndings))
		}
		input := structuredInput(randomBytes(r, r.IntN(13)), ending)
		differs, err := compareWithBaseline(input)
		if err != nil {
			t.Fatalf("maskText(%q) = %q, baseline %q: %v", input, maskText(input, nil), baselineMaskText(input, nil), err)
		}
		if differs {
			kept++
		}
	}
	if kept == 0 {
		t.Fatal("no structured input kept a reference")
	}
}

func FuzzMaskMatchesBaseline(f *testing.F) {
	f.Add([]byte{}, []byte{0, 0, 3, 0, 0, 2})
	f.Add([]byte{16, 0, 9, 14, 40, 41, 14, 21, 1, 9, 14, 50, 14, 18}, []byte{})
	f.Add([]byte{14, 17, 14, 9, 2, 11, 35, 50, 21, 48}, []byte{})
	f.Add([]byte{0, 9, 14, 35, 50}, []byte{})
	f.Fuzz(func(t *testing.T, parts, ending []byte) {
		input := structuredInput(parts[:min(len(parts), 64)], ending)
		if _, err := compareWithBaseline(input); err != nil {
			t.Fatalf("maskText(%q) = %q, baseline %q: %v", input, maskText(input, nil), baselineMaskText(input, nil), err)
		}
	})
}

func randomBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func structuredInput(parts, ending []byte) string {
	var b strings.Builder
	for _, part := range parts {
		b.WriteString(structuredParts[int(part)%len(structuredParts)])
	}
	if len(ending) >= len(structuredEndings) {
		var pick [6]string
		for i, choices := range structuredEndings {
			pick[i] = choices[int(ending[i])%len(choices)]
		}
		b.WriteString(pick[0] + pick[1] + strings.Replace(pick[2], "%s", pick[3]+pick[4], 1) + pick[5])
	}
	return b.String()
}

func compareWithBaseline(input string) (bool, error) {
	got, want := maskText(input, nil), baselineMaskText(input, nil)
	references := endReferences(input)
	widest := ""
	if len(references) > 0 {
		widest = input[references[0][1]:references[0][2]]
	}
	if strings.Count(got, "hunter2") > strings.Count(want, "hunter2")+strings.Count(widest, "hunter2") {
		return false, errors.New("shows hunter2 that the baseline masks")
	}
	if got == want {
		return false, nil
	}
	if len(references) == 0 {
		return false, errors.New("differs from the baseline without a reference at the end of the input")
	}
	p := 0
	for p < len(got) && p < len(want) && got[p] == want[p] {
		p++
	}
	if !baselineTail.MatchString(want[p:]) {
		return false, errors.New("differs from the baseline before the final value")
	}
	for _, reference := range references {
		syntax, from, to := reference[0], reference[1], reference[2]
		shown, prefixed := strings.CutPrefix(got[p:], input[syntax:from])
		shown, suffixed := strings.CutSuffix(shown, input[to:])
		if prefixed && suffixed && maskedFrom(shown, input[from:to]) {
			return true, nil
		}
	}
	return false, errors.New("shows more than a reference token at the end of the input")
}

func endReferences(s string) [][3]int {
	to := len(strings.TrimRight(s, " \t\r\n"))
	quote := byte(0)
	if to > 0 && (s[to-1] == '"' || s[to-1] == '\'') {
		to--
		quote = s[to]
	}
	run := strings.LastIndexAny(s[:to], " \t\r\n\"'") + 1
	if quote != 0 {
		if run == 0 || s[run-1] != quote || !validReference(s[run:to]) {
			return nil
		}
		if strings.HasSuffix(strings.TrimRight(s[:run-1], " \t"), "\n") {
			return [][3]int{{run - 1, run, to}}
		}
		return [][3]int{{run, run, to}}
	}
	var references [][3]int
	for from := run; from < to; from++ {
		boundary := from == run && (run == 0 || s[run-1] != '"' && s[run-1] != '\'') || from > run && (s[from-1] == ':' || s[from-1] == '=')
		if !boundary || !validReference(s[from:to]) {
			continue
		}
		syntax := from
		if before := strings.TrimRight(s[:from], " \t"); from == run && strings.HasSuffix(before, "\n") {
			header := strings.TrimRight(before[:len(before)-1], " \t\r")
			if strings.HasSuffix(header, "|-") || strings.HasSuffix(header, ">-") {
				syntax = len(header) - 2
			}
		}
		references = append(references, [3]int{syntax, from, to})
	}
	return references
}

func validReference(token string) bool {
	return referenceShape.MatchString(token) && !strings.Contains(token, redacted)
}

func maskedFrom(shown, token string) bool {
	parts := strings.Split(shown, redacted)
	if len(parts) == 1 {
		return shown == token
	}
	first, last := parts[0], parts[len(parts)-1]
	if len(first)+len(last) >= len(token) || !strings.HasPrefix(token, first) || !strings.HasSuffix(token, last) {
		return false
	}
	rest := token[len(first) : len(token)-len(last)]
	for _, part := range parts[1 : len(parts)-1] {
		if rest == "" {
			return false
		}
		i := strings.Index(rest[1:], part)
		if i < 0 {
			return false
		}
		rest = rest[1+i+len(part):]
	}
	return rest != ""
}

func baselineMaskText(s string, snapshot *literalSet) string {
	if snapshot != nil {
		s = snapshot.replacer.Replace(s)
	}
	if strings.Contains(s, "-----BEGIN ") {
		var out replacements
		walkPrivateKeys(s, func(start, end int, _ bool) bool {
			out.add(s, start, end, redacted)
			return true
		})
		s = out.finish(s)
	}
	if strings.Contains(s, "://") {
		s = redactCapture(s, uriCredentials)
	}
	if strings.IndexAny(s, ":=") >= 0 {
		s = redactCapture(s, cookieHeader)
		s = redactCapture(s, authHeader)
		s = baselineMaskAssignments(s)
	}
	return redactCapture(s, tokenPattern(s))
}

func baselineMaskAssignments(s string) string {
	var valueKeys map[int]bool
	if strings.Contains(s, "\n") {
		valueKeys = yamlValueKeys(s)
	}
	var out replacements
	flow := false
	lineStart := 0
	for offset := 0; offset < len(s); {
		match := textField.FindStringSubmatchIndex(s[offset:])
		if match == nil {
			break
		}
		key, start := offset+match[0], offset+match[1]
		for i := offset; i < key; i++ {
			switch s[i] {
			case '{', '[':
				flow = true
			case '}', ']':
				flow = false
			case '\n':
				flow = false
				lineStart = i + 1
			case '\r':
				flow = false
			}
		}
		separator := offset + match[2]
		equals := s[separator] == '='
		offset = start
		if assignmentInPath(s, key) {
			continue
		}
		name := strings.Trim(strings.TrimPrefix(strings.TrimRight(s[key:separator], " \t"), "--"), `"'`)
		if !valueKeys[key] && strings.EqualFold(name, "value") {
			continue
		}

		if !equals && !flow && start < len(s) {
			if header := blockHeader.FindStringSubmatchIndex(s[start:]); header != nil {
				comment := ""
				if header[2] != -1 {
					comment = s[start+header[2] : start+header[3]]
				}
				end := yamlBlockEnd(s, key-lineStart, start+header[1]-1, false)
				out.add(s, start, end, redacted+comment)
				offset = end
				if last := strings.LastIndexByte(s[start:end], '\n'); last >= 0 {
					lineStart = start + last + 1
				}
				continue
			}
		}

		from, end := assignmentValue(s, start, equals, flow)
		if from != end {
			out.add(s, from, end, redacted)
			offset = end
		} else if !equals && !flow && strings.Trim(s[lineStart:key], " \t-+") == "" {
			if child, end, ok := yamlChildBlock(s, start, key-lineStart); ok {
				out.add(s, child, end, redacted)
				offset = end
			}
		}
		if last := strings.LastIndexByte(s[start:offset], '\n'); last >= 0 {
			lineStart = start + last + 1
			flow = false
		}
	}
	return out.finish(s)
}
