package termui

import (
	"strings"
	"unicode/utf8"
)

// Sanitize returns s safe to write to a terminal.
//
// It strips:
//   - all C0 control characters (U+0000–U+001F) and DEL (U+007F), except '\n'
//     and '\t'. '\r' is stripped, which normalizes CRLF to LF and prevents
//     carriage-return line-overwrite spoofing.
//   - all C1 control characters (U+0080–U+009F), consuming 8-bit CSI/OSC/DCS/
//     SOS/PM/APC sequences through their terminators or EOF. A standalone raw
//     byte 0x80–0x9F (invalid UTF-8, but a C1 control to an 8-bit terminal)
//     is treated exactly like the UTF-8 encoded rune, both as an introducer
//     and as the ST (0x9C) terminator.
//   - all 7-bit ANSI/ECMA-48 escape sequences (CSI, OSC including OSC 8
//     hyperlinks, DCS, SOS, PM, APC, and 2-byte/nF escapes), including
//     unterminated sequences.
//   - Unicode bidirectional control characters: overrides/isolates
//     (U+202A–U+202E, U+2066–U+2069) and directional marks (U+061C, U+200E,
//     U+200F).
//   - the Unicode tag block (U+E0000–U+E007F).
//
// Inside DCS and SOS strings a doubled ESC (tmux passthrough) is payload; in
// OSC, PM and APC strings any ESC other than ST aborts the string.
//
// Other invalid UTF-8 bytes are replaced with U+FFFD so raw invalid bytes never
// reach the terminal. Sanitize is idempotent and allocates nothing when s is
// already clean.
func Sanitize(s string) string {
	return sanitize(s, false)
}

// SanitizeLine returns a single-line terminal-safe version of s suitable for
// labels, host names, environment badges and Tier 2 salient targets.
//
// In addition to everything Sanitize strips, SanitizeLine replaces '\n', '\t',
// and Unicode line/paragraph separators (U+2028, U+2029) with ASCII space so
// untrusted single-line fields cannot forge new lines on an approval card.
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
				// Strip '\r', remaining C0 controls, and DEL (0x7F).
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
				// A standalone raw byte 0x80-0x9F is a C1 control to an 8-bit
				// terminal; handle it exactly like its UTF-8 encoded form.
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

// skipESC advances past an ESC (0x1B) sequence starting at escIdx.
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
		// ECMA-48 nF / Fp / Fe / Fs sequence: 0+ intermediate bytes (0x20-0x2F)
		// followed by a final byte (0x30-0x7E).
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2F {
			j++
		}
		if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7E {
			j++
		}
		return j
	}
}

// skipCSI advances past CSI parameter bytes (0x30-0x3F), intermediate bytes
// (0x20-0x2F), and optional final byte (0x40-0x7E).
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

// skipC1 advances past the C1 control c (whose encoding ends just before
// next) and, for introducers, through the sequence it starts.
func skipC1(s string, c rune, next int) int {
	switch c {
	case 0x9B: // CSI
		return skipCSI(s, next)
	case 0x9D: // OSC
		return skipStringSequence(s, next, stringOSC)
	case 0x90, 0x98: // DCS, SOS
		return skipStringSequence(s, next, stringDCS)
	case 0x9E, 0x9F: // PM, APC
		return skipStringSequence(s, next, stringPMAPC)
	default:
		return next
	}
}

// stringKind selects how a control string payload ends.
type stringKind int

const (
	// stringOSC ends at ST, BEL, CAN/SUB, or an ESC that starts a new
	// sequence (xterm accepts BEL as the OSC terminator).
	stringOSC stringKind = iota
	// stringDCS (DCS and SOS) ends at ST or CAN/SUB. A doubled ESC is part
	// of the payload (tmux passthrough escapes inner ESC bytes this way), so
	// the enclosed sequence and its text are removed with the wrapper. Any
	// other ESC aborts the string and starts a new sequence.
	stringDCS
	// stringPMAPC ends at ST, CAN/SUB, or an ESC that starts a new sequence.
	stringPMAPC
)

// skipStringSequence advances past an OSC/DCS/SOS/PM/APC string payload until
// its terminator (see stringKind) or EOF (unterminated). ST is recognized as
// ESC \, as UTF-8 U+009C, and as a standalone raw 0x9C byte; a 0x9C byte
// inside a valid multi-byte rune is ordinary text.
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
			// Another ESC cancels the string and starts a fresh escape sequence.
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
