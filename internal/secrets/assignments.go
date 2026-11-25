package secrets

import (
	"regexp"
	"strings"
)

// Common credential field names, including namespaced env vars and camelCase.
const field = `(?:[a-z0-9]+[_-])*(?:password|passwd|passphrase|token|secret|api[_-]?key|access[_-]?key|private[_-]?key|(?:access|auth|refresh|id)[_-]?token|client[_-]?secret)`

var (
	textField    = regexp.MustCompile(`(?i)(?:\b` + field + `\b|"` + field + `"|'` + field + `')[ \t]*[:=][ \t]*`)
	jsonField    = regexp.MustCompile(`(?i)^(?:` + field + `|authorization)$`)
	doubleQuoted = regexp.MustCompile(`(?s)^"(?:[^"\\]|\\.)*"`)
	singleQuoted = regexp.MustCompile(`^'(?:[^']|'')*'`)
	blockHeader  = regexp.MustCompile(`^[|>](?:[+-][1-9]?|[1-9][+-]?)?([ \t]+#[^\r\n]*)?[ \t]*\r?\n`)
)

func maskAssignments(s string) string {
	var out replacements
	flow := false
	for offset := 0; offset < len(s); {
		match := textField.FindStringIndex(s[offset:])
		if match == nil {
			break
		}
		key, start := offset+match[0], offset+match[1]
		for i := offset; i < key; i++ {
			switch s[i] {
			case '{', '[':
				flow = true
			case '}', ']', '\r', '\n':
				flow = false
			}
		}
		// A bare key may not have matched only the suffix of a path or name.
		if key > 0 && strings.ContainsRune("_-./", rune(s[key-1])) {
			offset = start
			continue
		}
		assignment := s[key:start]
		equals := strings.Contains(assignment, "=")
		if !equals && !flow && start < len(s) && strings.ContainsRune("|>", rune(s[start])) {
			if header := blockHeader.FindStringSubmatchIndex(s[start:]); header != nil {
				comment := ""
				if header[2] != -1 {
					comment = s[start+header[2] : start+header[3]]
				}
				end := yamlBlockEnd(s, key, start+header[1]-1)
				out.add(s, start, end, redacted+comment)
				offset = end
				continue
			}
		}
		from, end := assignmentValue(s, start, equals, flow)
		out.add(s, from, end, redacted)
		offset = end
	}
	return out.finish(s)
}

func assignmentValue(s string, start int, equals, flow bool) (int, int) {
	if start == len(s) {
		return start, start
	}
	var quoted *regexp.Regexp
	switch s[start] {
	case '"':
		quoted = doubleQuoted
	case '\'':
		quoted = singleQuoted
	}
	if quoted != nil {
		if match := quoted.FindStringIndex(s[start:]); match != nil {
			return start + 1, start + match[1] - 1
		}
		// Truncated output can end in a partial quoted value.
		return start + 1, len(s)
	}
	end := start
	for end < len(s) {
		ch := s[end]
		if strings.ContainsRune("\r\n", rune(ch)) ||
			(flow && strings.ContainsRune(",]}", rune(ch))) ||
			(equals && strings.ContainsRune(" \t&;,]}\"'<>", rune(ch))) ||
			(ch == '#' && (end == start || s[end-1] == ' ' || s[end-1] == '\t')) {
			break
		}
		end++
	}
	return start, start + len(strings.TrimRight(s[start:end], " \t"))
}

func yamlBlockEnd(s string, key, end int) int {
	lineStart := strings.LastIndexByte(s[:key], '\n') + 1
	indent := len(s[lineStart:key]) - len(strings.TrimLeft(s[lineStart:key], " "))
	for end+1 < len(s) {
		line, _, _ := strings.Cut(s[end+1:], "\n")
		content := strings.TrimLeft(line, " ")
		if strings.TrimSpace(content) != "" && len(line)-len(content) <= indent {
			break
		}
		end += 1 + len(line)
	}
	if s[end-1] == '\r' {
		end--
	}
	return end
}
