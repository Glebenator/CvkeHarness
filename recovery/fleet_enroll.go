package recovery

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
)

// DefaultFleetDispatcher is the target executor path enroll snippets name.
const DefaultFleetDispatcher = "/usr/local/bin/cvkeharness"

// FleetEnrollLine returns the authorized_keys line that enrols the
// controller key publicKey (one OpenSSH public-key line) on a target:
//
//	restrict,command="<dispatcher> recovery fleet-dispatch",from="<from>" <type> <key> [comment]
//
// restrict disables PTY allocation and all forwarding; command= forces
// every session into fleet-dispatch whatever the client asks for; from=
// limits the key to the controller's literal addresses or CIDR blocks.
// dispatcher must be a clean absolute path of literal characters (sshd runs
// the forced command through the account's shell, so nothing in it may be
// shell syntax). Private keys are refused.
func FleetEnrollLine(dispatcher string, from []string, publicKey []byte) (string, error) {
	if dispatcher == "" {
		dispatcher = DefaultFleetDispatcher
	}
	if !fleetPath(dispatcher) || len(dispatcher) > 256 || dispatcher == "/" {
		return "", fmt.Errorf("--binary must be a clean absolute path of letters, digits and _ . / -")
	}
	sources, err := fleetSources(from)
	if err != nil {
		return "", err
	}
	key, err := parsePublicKeyLine(publicKey)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`restrict,command="%s recovery fleet-dispatch",from="%s" %s`, dispatcher, strings.Join(sources, ","), key), nil
}

// fleetSources validates from= entries: literal IP addresses or CIDR blocks
// (in canonical masked form), never host names, wildcards or negations.
func fleetSources(from []string) ([]string, error) {
	if len(from) == 0 || len(from) > 16 {
		return nil, fmt.Errorf("--from needs 1..16 controller addresses or CIDR blocks")
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range from {
		var canonical string
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil || p != p.Masked() || p.Bits() == 0 || p.Addr().Zone() != "" {
				return nil, fmt.Errorf("--from entry %q is not a canonical CIDR block (host bits clear, not /0)", s)
			}
			canonical = p.String()
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("--from entry %q is not a literal IP address or CIDR block", s)
			}
			canonical = a.String()
		}
		if seen[canonical] {
			return nil, fmt.Errorf("duplicate --from entry %s", canonical)
		}
		seen[canonical] = true
		out = append(out, canonical)
	}
	return out, nil
}

// publicKeyTypes are the key algorithms accepted for enrolment.
var publicKeyTypes = map[string]bool{
	"ssh-ed25519": true, "sk-ssh-ed25519@openssh.com": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true, "ssh-rsa": true,
}

// parsePublicKeyLine checks one "<type> <base64> [comment]" line by decoding
// its SSH wire encoding completely, and returns it normalised.
func parsePublicKeyLine(b []byte) (string, error) {
	if bytes.Contains(b, []byte("PRIVATE KEY")) || bytes.HasPrefix(bytes.TrimSpace(b), []byte("-----BEGIN")) || bytes.HasPrefix(b, []byte("PuTTY-User-Key-File")) {
		return "", fmt.Errorf("refusing a private key: pass the controller's public key (the .pub file)")
	}
	line := string(bytes.TrimRight(b, "\r\n"))
	if len(line) > 16<<10 || strings.ContainsAny(line, "\r\n\x00") {
		return "", fmt.Errorf("--key must hold exactly one OpenSSH public-key line")
	}
	f := strings.Fields(line)
	if len(f) < 2 || !publicKeyTypes[f[0]] {
		return "", fmt.Errorf("--key is not an OpenSSH public key of a supported type (ed25519, ECDSA, RSA >= 2048 bits); options prefixes are not accepted")
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(f[1])
	if err != nil || base64.StdEncoding.EncodeToString(blob) != f[1] {
		return "", fmt.Errorf("--key has an invalid base64 key blob")
	}
	if err = checkKeyBlob(f[0], blob); err != nil {
		return "", fmt.Errorf("--key: %w", err)
	}
	out := f[0] + " " + f[1]
	if comment := strings.Join(f[2:], " "); comment != "" {
		if len(comment) > 128 || strings.ContainsAny(comment, `"\`) || strings.IndexFunc(comment, func(r rune) bool { return r < 0x20 || r >= 0x7f }) >= 0 {
			return "", fmt.Errorf("--key comment must be at most 128 printable ASCII characters without quotes or backslashes")
		}
		out += " " + comment
	}
	return out, nil
}

// checkKeyBlob decodes the wire form of a public key of type t and requires
// it to be well formed and fully consumed.
func checkKeyBlob(t string, blob []byte) error {
	r := wireReader{b: blob}
	if r.text() != t {
		return fmt.Errorf("key blob type does not match %s", t)
	}
	switch t {
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		if len(r.bytes()) != 32 {
			return fmt.Errorf("invalid ed25519 public key")
		}
	case "ssh-rsa":
		e, n := new(big.Int).SetBytes(r.mpint()), new(big.Int).SetBytes(r.mpint())
		if e.Sign() <= 0 || e.Bit(0) == 0 || e.BitLen() > 64 || n.BitLen() < 2048 || n.BitLen() > 16384 || n.Bit(0) == 0 {
			return fmt.Errorf("invalid RSA public key or modulus below 2048 bits")
		}
	default: // ECDSA
		curve := strings.TrimSuffix(t[strings.LastIndexByte(t, '-')+1:], "@openssh.com")
		var point []byte
		if r.text() == curve {
			point = r.bytes()
		}
		if len(point) == 0 || len(point) != map[string]int{"nistp256": 65, "nistp384": 97, "nistp521": 133}[curve] || point[0] != 4 {
			return fmt.Errorf("invalid ECDSA public key")
		}
	}
	if strings.HasPrefix(t, "sk-") && r.text() == "" {
		return fmt.Errorf("security-key public key has no application")
	}
	if r.bad || len(r.b) != 0 {
		return fmt.Errorf("malformed or trailing key blob data")
	}
	return nil
}

// wireReader reads SSH wire-format length-prefixed strings; any overrun
// sets bad.
type wireReader struct {
	b   []byte
	bad bool
}

func (w *wireReader) bytes() []byte {
	if len(w.b) < 4 {
		w.bad = true
		return nil
	}
	n := binary.BigEndian.Uint32(w.b)
	if uint64(n) > uint64(len(w.b)-4) {
		w.bad = true
		return nil
	}
	out := w.b[4 : 4+n]
	w.b = w.b[4+n:]
	return out
}

func (w *wireReader) text() string { return string(w.bytes()) }

// mpint reads a non-negative multiple-precision integer in minimal form.
func (w *wireReader) mpint() []byte {
	b := w.bytes()
	if len(b) == 0 || b[0]&0x80 != 0 || (len(b) > 1 && b[0] == 0 && b[1]&0x80 == 0) {
		w.bad = true
		return nil
	}
	return b
}
