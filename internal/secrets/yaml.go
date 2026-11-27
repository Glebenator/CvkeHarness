// Locates YAML value keys whose sibling name or key field identifies a secret.

package secrets

import (
	"regexp"
	"strings"
)

var yamlPairField = regexp.MustCompile(`(?i)^(name|key|value|"name"|"key"|"value"|'name'|'key'|'value')[ \t]*:[ \t]*`)

func yamlValueKeys(s string) map[int]bool {
	type mapping struct {
		indent    int
		secret    bool
		valueKeys []int
	}
	var stack []mapping
	var masked map[int]bool
	finish := func() {
		last := stack[len(stack)-1]
		if last.secret && len(last.valueKeys) > 0 {
			if masked == nil {
				masked = make(map[int]bool)
			}
			for _, key := range last.valueKeys {
				masked[key] = true
			}
		}
		stack = stack[:len(stack)-1]
	}

	for offset := 0; offset < len(s); {
		line, _, _ := strings.Cut(s[offset:], "\n")
		start := offset
		offset += len(line) + 1
		content := strings.TrimLeft(line, " \t")
		if strings.TrimSpace(content) == "" || strings.HasPrefix(content, "#") {
			continue
		}
		indent := len(line) - len(content)
		sequence := yamlSequenceItem(content)
		boundary := sequence || content == "---" || content == "..."
		for len(stack) > 0 {
			last := stack[len(stack)-1]
			if last.indent < indent || last.indent == indent && !boundary {
				break
			}
			finish()
		}
		if sequence {
			content = strings.TrimLeft(content[1:], " \t")
			indent = len(line) - len(content)
		}
		match := yamlPairField.FindStringSubmatchIndex(content)
		if match == nil {
			continue
		}
		if len(stack) == 0 || stack[len(stack)-1].indent < indent {
			stack = append(stack, mapping{indent: indent})
		}
		current := &stack[len(stack)-1]
		field := strings.Trim(content[match[2]:match[3]], `"'`)
		if strings.EqualFold(field, "value") {
			current.valueKeys = append(current.valueKeys, start+indent)
		} else {
			from, end := assignmentValue(content, match[1], false, false)
			current.secret = current.secret || jsonField.MatchString(content[from:end])
		}
	}
	for len(stack) > 0 {
		finish()
	}
	return masked
}
