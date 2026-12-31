// Tests fleet SSH enrollment line generation, key type validation, and source CIDR checks.

package recovery

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"runtime"
	"strings"
	"testing"
)

func wireString(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

func pubLine(t string, blob []byte, comment string) []byte {
	line := t + " " + base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		line += " " + comment
	}
	return []byte(line + "\n")
}

func TestFleetEnrollLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("recovery is unsupported on Windows")
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edBlob := wireString([]byte("ssh-ed25519"), pub)
	line, err := FleetEnrollLine("", []string{"10.0.0.5", "10.1.0.0/16"}, pubLine("ssh-ed25519", edBlob, "controller@lab"))
	want := `restrict,command="/usr/local/bin/cvkeharness recovery fleet-dispatch",from="10.0.0.5,10.1.0.0/16" ssh-ed25519 ` + base64.StdEncoding.EncodeToString(edBlob) + " controller@lab"
	if err != nil || line != want {
		t.Fatalf("%q %v", line, err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e := []byte{1, 0, 1}
	n := append([]byte{0}, rk.N.Bytes()...)
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string][]byte{
		"ecdsa": pubLine("ecdsa-sha2-nistp256", wireString([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), point), ""),
		"rsa":   pubLine("ssh-rsa", wireString([]byte("ssh-rsa"), e, n), "ops key"),
	} {
		if _, err = FleetEnrollLine("/opt/cvke/bin/cvkeharness", []string{"fd00::1"}, key); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	good := pubLine("ssh-ed25519", edBlob, "")
	for name, c := range map[string]struct {
		binary string
		from   []string
		key    []byte
	}{
		"private key":        {"", []string{"10.0.0.5"}, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n")},
		"pem private":        {"", []string{"10.0.0.5"}, []byte("-----BEGIN RSA PRIVATE KEY-----\n")},
		"type mismatch":      {"", []string{"10.0.0.5"}, pubLine("ssh-rsa", edBlob, "")},
		"short ed25519":      {"", []string{"10.0.0.5"}, pubLine("ssh-ed25519", wireString([]byte("ssh-ed25519"), pub[:31]), "")},
		"trailing blob":      {"", []string{"10.0.0.5"}, pubLine("ssh-ed25519", append(edBlob, 0), "")},
		"weak rsa":           {"", []string{"10.0.0.5"}, pubLine("ssh-rsa", wireString([]byte("ssh-rsa"), e, append([]byte{0}, small.N.Bytes()...)), "")},
		"dsa":                {"", []string{"10.0.0.5"}, pubLine("ssh-dss", edBlob, "")},
		"options prefix":     {"", []string{"10.0.0.5"}, append([]byte(`command="sh" `), good...)},
		"two lines":          {"", []string{"10.0.0.5"}, append(append([]byte{}, good...), good...)},
		"quote in comment":   {"", []string{"10.0.0.5"}, pubLine("ssh-ed25519", edBlob, `a" ,command="sh`)},
		"bad base64":         {"", []string{"10.0.0.5"}, []byte("ssh-ed25519 AAAA$$$\n")},
		"no from":            {"", nil, good},
		"hostname from":      {"", []string{"controller.example"}, good},
		"wildcard from":      {"", []string{"10.0.0.*"}, good},
		"negated from":       {"", []string{"!10.0.0.5"}, good},
		"unmasked cidr":      {"", []string{"10.0.0.5/8"}, good},
		"everything":         {"", []string{"0.0.0.0/0"}, good},
		"injected from":      {"", []string{`10.0.0.5",command="sh`}, good},
		"duplicate from":     {"", []string{"10.0.0.5", "10.0.0.5"}, good},
		"relative binary":    {"cvkeharness", []string{"10.0.0.5"}, good},
		"shell binary":       {"/usr/bin/cvkeharness; sh", []string{"10.0.0.5"}, good},
		"quoted binary":      {`/usr/bin/x"`, []string{"10.0.0.5"}, good},
		"unclean binary":     {"/usr/local/../bin/cvkeharness", []string{"10.0.0.5"}, good},
		"spaces in binary":   {"/opt/my tools/cvkeharness", []string{"10.0.0.5"}, good},
		"dollar in binary":   {"/opt/$HOME/cvkeharness", []string{"10.0.0.5"}, good},
		"empty key":          {"", []string{"10.0.0.5"}, nil},
		"control in comment": {"", []string{"10.0.0.5"}, pubLine("ssh-ed25519", edBlob, "a\x1b[2Jb")},
	} {
		if line, err := FleetEnrollLine(c.binary, c.from, c.key); err == nil {
			t.Errorf("%s accepted: %s", name, line)
		} else if name == "private key" && !strings.Contains(err.Error(), "private key") {
			t.Errorf("private key refusal unclear: %v", err)
		}
	}
}
