package secrets

import (
	"encoding/json"
	"strings"
)

func looksLikeJSON(s string) bool {
	first := strings.TrimLeft(s, " \t\r\n")
	return len(first) > 0 && strings.IndexByte(`[{"-0123456789tfn`, first[0]) >= 0 && json.Valid([]byte(s))
}

// Walk the lexical tokens of valid JSON. Mask decoded strings so escapes
// cannot hide a credential, and keep untouched spelling and whitespace.
func maskJSON(s string, snapshot *literalSet) string {
	var out replacements
	for i := 0; i < len(s); {
		switch s[i] {
		case '"':
			end := jsonStringEnd(s, i)
			value := s[i+1 : end-1]
			if strings.Contains(value, `\`) {
				_ = json.Unmarshal([]byte(s[i:end]), &value)
			}
			next := skipJSONSpace(s, end)
			isKey := next < len(s) && s[next] == ':'
			if masked := maskJSONString(value, isKey, snapshot); masked != value {
				encoded, _ := json.Marshal(masked)
				out.add(s, i, end, string(encoded))
			}
			i = end
			if isKey && jsonField.MatchString(value) {
				start := skipJSONSpace(s, next+1)
				i = jsonValueEnd(s, start)
				out.add(s, start, i, `"`+redacted+`"`)
			}
		case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 't', 'f', 'n':
			end := jsonValueEnd(s, i)
			if snapshot != nil && snapshot.replacer.Replace(s[i:end]) != s[i:end] {
				out.add(s, i, end, `"`+redacted+`"`)
			}
			i = end
		default:
			i++
		}
	}
	return out.finish(s)
}

func maskJSONString(s string, isKey bool, snapshot *literalSet) string {
	if snapshot.contains(s) {
		return redacted
	}
	// Logs and transcripts can hold complete JSON objects in string fields.
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if !isKey && len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid([]byte(s)) {
		return maskJSON(s, snapshot)
	}
	return maskText(s, snapshot)
}

func skipJSONSpace(s string, i int) int {
	for i < len(s) && strings.ContainsRune(" \t\r\n", rune(s[i])) {
		i++
	}
	return i
}

func jsonStringEnd(s string, start int) int {
	for i := start + 1; ; i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
}

func jsonValueEnd(s string, start int) int {
	switch s[start] {
	case '"':
		return jsonStringEnd(s, start)
	case '[', '{':
		depth := 1
		for i := start + 1; ; i++ {
			switch s[i] {
			case '"':
				i = jsonStringEnd(s, i) - 1
			case '[', '{':
				depth++
			case ']', '}':
				depth--
				if depth == 0 {
					return i + 1
				}
			}
		}
	default:
		i := start + 1
		for i < len(s) && !strings.ContainsRune(",]} \t\r\n", rune(s[i])) {
			i++
		}
		return i
	}
}
