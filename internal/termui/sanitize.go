// Strips terminal escape sequences, control characters, Bidi overrides, and Unicode tag runes.

package termui

import (
	"strings"
	"unicode/utf8"
)

func Sanitize(s string) string {
	return sanitize(s, false)
}

func SanitizeLine(s string) string {
	return sanitize(s, true)
}

func sanitize(s string, singleLine bool) string {
	var out strings.Builder
	writing := false

	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			if isCleanASCII(b, singleLine) {
				if writing {
					out.WriteByte(b)
				}
				i++
				continue
			}

			if !writing {
				out.Grow(len(s))
				out.WriteString(s[:i])
				writing = true
			}

			switch {
			case b == 0x1B:
				i = skipESC(s, i)
			case singleLine && (b == '\n' || b == '\t'):
				out.WriteByte(' ')
				i++
			default:
				i++
			}
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if !writing {
				out.Grow(len(s))
				out.WriteString(s[:i])
				writing = true
			}
			if b <= 0x9F {
				i = skipC1(s, rune(b), i+1)
				continue
			}
			out.WriteRune(utf8.RuneError)
			i++
			continue
		}

		if r >= 0x80 && r <= 0x9F {
			if !writing {
				out.Grow(len(s))
				out.WriteString(s[:i])
				writing = true
			}
			i = skipC1(s, r, i+size)
			continue
		}

		if isBidiControl(r) || isUnicodeTag(r) {
			if !writing {
				out.Grow(len(s))
				out.WriteString(s[:i])
				writing = true
			}
			i += size
			continue
		}

		if singleLine && (r == 0x2028 || r == 0x2029) {
			if !writing {
				out.Grow(len(s))
				out.WriteString(s[:i])
				writing = true
			}
			out.WriteByte(' ')
			i += size
			continue
		}

		if writing {
			out.WriteString(s[i : i+size])
		}
		i += size
	}

	if !writing {
		return s
	}
	return out.String()
}

func isCleanASCII(b byte, singleLine bool) bool {
	if b >= 0x20 && b < 0x7F {
		return true
	}
	return !singleLine && (b == '\n' || b == '\t')
}

func isBidiControl(r rune) bool {
	return r == 0x061C ||
		r == 0x200E ||
		r == 0x200F ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069)
}

func isUnicodeTag(r rune) bool {
	return r >= 0xE0000 && r <= 0xE007F
}

func skipESC(s string, escIdx int) int {
	j := escIdx + 1
	if j >= len(s) {
		return j
	}
	switch s[j] {
	case '[':
		return skipCSI(s, j+1)
	case ']':
		return skipStringSequence(s, j+1, stringOSC)
	case 'P', 'X':
		return skipStringSequence(s, j+1, stringDCS)
	case '^', '_':
		return skipStringSequence(s, j+1, stringPMAPC)
	default:
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2F {
			j++
		}
		if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7E {
			j++
		}
		return j
	}
}

func skipCSI(s string, start int) int {
	j := start
	for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3F {
		j++
	}
	for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2F {
		j++
	}
	if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7E {
		j++
	}
	return j
}

func skipC1(s string, c rune, next int) int {
	switch c {
	case 0x9B:
		return skipCSI(s, next)
	case 0x9D:
		return skipStringSequence(s, next, stringOSC)
	case 0x90, 0x98:
		return skipStringSequence(s, next, stringDCS)
	case 0x9E, 0x9F:
		return skipStringSequence(s, next, stringPMAPC)
	default:
		return next
	}
}

type stringKind int

const (
	stringOSC stringKind = iota
	stringDCS
	stringPMAPC
)

func skipStringSequence(s string, start int, kind stringKind) int {
	for j := start; j < len(s); {
		b := s[j]
		if kind == stringOSC && b == 0x07 {
			return j + 1
		}
		if b == 0x18 || b == 0x1A {
			return j + 1
		}
		if b == 0x1B {
			if j+1 < len(s) && s[j+1] == '\\' {
				return j + 2
			}
			if kind == stringDCS && j+1 < len(s) && s[j+1] == 0x1B {
				j += 2
				continue
			}
			return j
		}
		if b >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[j:])
			if r == 0x9C || (r == utf8.RuneError && size == 1 && b == 0x9C) {
				return j + size
			}
			j += size
			continue
		}
		j++
	}
	return len(s)
}
