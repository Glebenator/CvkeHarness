// Masks secret values in key-value assignments, flags, and YAML scalar or block entries.

package secrets

import (
	"regexp"
	"strings"
	"unicode"
)

const field = `(?:[a-z0-9]+[._-])*(?:[a-z0-9]*(?:password|passwd|pwd|secret)|passphrase|token|api[_-]?key|access[_-]?key|private[_-]?key|(?:access|auth|refresh|id)[_-]?token|secret[_-]?key(?:[_-]base)?|credentials?)`

var (
	textField    = regexp.MustCompile(`(?i)(?:(?:--)?\b(?:` + field + `|value)\b|"(?:` + field + `|value)"|'(?:` + field + `|value)')[ \t]*([:=])[ \t]*`)
	jsonField    = regexp.MustCompile(`(?i)^(?:` + field + `|authorization|set-cookie)$`)
	doubleQuoted = regexp.MustCompile(`(?s)^"(?:[^"\\]|\\.)*"`)
	singleQuoted = regexp.MustCompile(`^'(?:[^']|'')*'`)
	blockHeader  = regexp.MustCompile(`^[|>](?:[+-][1-9]?|[1-9][+-]?)?([ \t]+#[^\r\n]*)?[ \t]*\r?\n`)
)

var referenceSchemes = []string{"env://", "file://", "keychain://", "exec://"}

func maskAssignments(s string) string {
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
				if body := start + header[1]; end > body && secretReference(strings.TrimSpace(s[body:end])) {
					continue
				}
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
			if secretReference(s[from:end]) {
				if from != start {
					continue
				}
				more := continuationEnd(s, end, lineStart)
				if flow {
					more = flowContinuationEnd(s, end)
				}
				if more == end {
					continue
				}
				end = more
			}
			out.add(s, from, end, redacted)
			offset = end
		} else if !equals && !flow && strings.Trim(s[lineStart:key], " \t-+") == "" {
			if child, end, ok := yamlChildBlock(s, start, key-lineStart); ok && !secretReference(unquoteScalar(strings.TrimSpace(s[child:end]))) {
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

func unquoteScalar(value string) string {
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
		return value[1 : len(value)-1]
	}
	return value
}

func continuationEnd(s string, end, lineStart int) int {
	keyIndent := len(s[lineStart:]) - len(strings.TrimLeft(s[lineStart:], " \t"))
	next := strings.IndexByte(s[end:], '\n')
	if next < 0 {
		return end
	}
	for i := end + next + 1; i < len(s); {
		line, _, _ := strings.Cut(s[i:], "\n")
		i += len(line) + 1
		content := strings.TrimLeft(line, " \t")
		if strings.TrimSpace(content) != "" {
			if len(line)-len(content) <= keyIndent {
				return end
			}
			return yamlBlockEnd(s, keyIndent, end+next, false)
		}
	}
	return end
}

func flowContinuationEnd(s string, end int) int {
	stop := strings.IndexAny(s[end:], ",]}")
	if stop < 0 {
		stop = len(s) - end
	}
	if !strings.ContainsAny(s[end:end+stop], "\r\n") {
		return end
	}
	return end + len(strings.TrimRight(s[end:end+stop], " \t\r\n"))
}

func secretReference(value string) bool {
	if strings.Contains(value, redacted) || strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("\"'`;,\\", r)
	}) {
		return false
	}
	for _, scheme := range referenceSchemes {
		if len(value) > len(scheme) && strings.HasPrefix(value, scheme) {
			return true
		}
	}
	return false
}

func assignmentInPath(s string, key int) bool {
	for i := key - 1; i >= 0; i-- {
		ch := s[i]
		if ch == '/' || ch == '\\' {
			return true
		}
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
			strings.ContainsRune("._-~", rune(ch))) {
			break
		}
	}
	return false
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

func yamlChildBlock(s string, start, indent int) (int, int, bool) {
	first, _, _ := strings.Cut(s[start:], "\n")
	if trimmed := strings.TrimSpace(first); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
		return 0, 0, false
	}
	headerEnd := start + len(first)
	for lineStart := headerEnd + 1; lineStart < len(s); {
		line, _, _ := strings.Cut(s[lineStart:], "\n")
		content := strings.TrimLeft(line, " \t")
		if strings.TrimSpace(content) == "" || strings.HasPrefix(content, "#") {
			lineStart += len(line) + 1
			continue
		}
		childIndent := len(line) - len(content)
		sequence := childIndent == indent && yamlSequenceItem(content)
		if childIndent <= indent && !sequence {
			break
		}
		child := lineStart + childIndent
		if sequence {
			child += len(content) - len(strings.TrimLeft(content[1:], " \t"))
		}
		return child, yamlBlockEnd(s, indent, lineStart-1, true), true
	}
	return 0, 0, false
}

func yamlSequenceItem(content string) bool {
	return len(content) >= 2 && content[0] == '-' && strings.ContainsRune(" \t", rune(content[1]))
}

func yamlBlockEnd(s string, indent, end int, indentlessSequence bool) int {
	for end+1 < len(s) {
		line, _, _ := strings.Cut(s[end+1:], "\n")
		content := strings.TrimLeft(line, " \t")
		if strings.TrimSpace(content) != "" {
			depth := len(line) - len(content)
			if depth < indent || depth == indent && !(indentlessSequence && yamlSequenceItem(content)) {
				break
			}
		}
		end += 1 + len(line)
	}
	if end > 0 && s[end-1] == '\r' {
		end--
	}
	return end
}
