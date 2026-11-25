package secrets

import (
	"regexp"
	"strings"
)

var (
	privateKeyMarker = regexp.MustCompile(`-----(?:BEGIN|END) (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----`)
	base64Line       = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// The visitor receives each complete or partial key span and whether it
// carries enough evidence for a policy decision. A new header bounds the
// previous span so one truncated key cannot swallow a later key block.
func walkPrivateKeys(s string, visit func(start, end int, confident bool) bool) {
	var start, body int
	var kind string
	for _, marker := range privateKeyMarker.FindAllStringIndex(s, -1) {
		i, end := marker[0], marker[1]
		if strings.HasPrefix(s[i:end], "-----BEGIN ") {
			if kind != "" {
				stop, confident := privateKeyRun(s[:i], body, kind == "PGP PRIVATE KEY BLOCK")
				if !visit(start, stop, confident) {
					return
				}
			}
			start, body = i, end
			kind = s[i+len("-----BEGIN ") : end-len("-----")]
		} else if kind != "" && s[i+len("-----END "):end-len("-----")] == kind {
			if !visit(start, end, true) {
				return
			}
			kind = ""
		}
	}
	if kind != "" {
		end, confident := privateKeyRun(s, body, kind == "PGP PRIVATE KEY BLOCK")
		visit(start, end, confident)
	}
}

func privateKeyRun(s string, start int, pgp bool) (end int, confident bool) {
	end = start
	line, rest, more := strings.Cut(s[start:], "\n")
	if !more || strings.TrimSpace(line) != "" {
		return end, false
	}
	offset := start + len(line) + 1
	for {
		line, rest, more = strings.Cut(rest, "\n")
		payload := strings.TrimSpace(line)
		switch {
		case base64Line.MatchString(payload):
			end = offset + len(strings.TrimRight(line, "\r"))
			confident = confident || len(strings.TrimRight(payload, "=")) >= 40
		case end == start && privateKeyMetadata(payload, pgp):
			// ASCII armor can place metadata before its payload.
		case pgp && end > start && strings.HasPrefix(payload, "=") && base64Line.MatchString(payload[1:]):
			// Optional armor checksum.
			return offset + len(strings.TrimRight(line, "\r")), confident
		default:
			return end, confident
		}
		if !more {
			return end, confident
		}
		offset += len(line) + 1
	}
}

func privateKeyMetadata(line string, pgp bool) bool {
	if line == "" {
		return true
	}
	name, _, _ := strings.Cut(line, ":")
	if pgp {
		return name == "Version" || name == "Comment"
	}
	return name == "Proc-Type" || name == "DEK-Info"
}
