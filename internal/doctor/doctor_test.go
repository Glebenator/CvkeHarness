// Tests doctor line shortening, loopback TCP probing, tilde formatting, and no-resolve notes.

package doctor

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
)

func TestShortenLine(t *testing.T) {
	if got := shortenLine(strings.Repeat("z", 5000)); len([]rune(got)) != maxDoctorLine || !strings.HasSuffix(got, "…") {
		t.Fatalf("shortenLine kept %d runes", len([]rune(got)))
	}
}

func TestProbeLocalTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener: %v", err)
	}
	addr := ln.Addr().String()
	if !probeLocalTCP(addr) {
		t.Fatalf("probeLocalTCP(%s) = false with a listener", addr)
	}
	ln.Close()
	if probeLocalTCP(addr) {
		t.Fatalf("probeLocalTCP(%s) = true after close", addr)
	}
}

func TestTildePath(t *testing.T) {
	home := filepath.FromSlash("/Users/op")
	sep := string(filepath.Separator)
	for in, want := range map[string]string{
		home + sep + ".cvkeharness":                  "~" + sep + ".cvkeharness",
		"chmod 700 " + home + sep + "x":              "chmod 700 ~" + sep + "x",
		"chmod 700 " + home:                          "chmod 700 ~",
		home:                                         "~",
		"(" + home + ")":                             "(~)",
		filepath.FromSlash("/Users/operator"):        filepath.FromSlash("/Users/operator"),
		filepath.FromSlash("/Users/op.old/x"):        filepath.FromSlash("/Users/op.old/x"),
		filepath.FromSlash("/private/Users/op/x"):    filepath.FromSlash("/private/Users/op/x"),
		"a " + home + sep + "b, " + home + sep + "c": "a ~" + sep + "b, ~" + sep + "c",
	} {
		if got := tildePath(home, in); got != want {
			t.Errorf("tildePath(%q) = %q, want %q", in, got, want)
		}
	}
	if got := tildePath(string(filepath.Separator), "/etc/x"); got != "/etc/x" {
		t.Errorf("root home rewrote %q", got)
	}
}

func TestRunNoResolveNote(t *testing.T) {
	home := t.TempDir()
	report := Run(context.Background(), Options{
		ConfigDir:     filepath.Join(home, config.DirName),
		HomeDir:       home,
		OS:            "darwin",
		Arch:          "arm64",
		NoResolve:     true,
		SandboxStatus: func() sandbox.Status { return sandbox.Status{Available: true, Mechanism: "seatbelt"} },
		Privileges:    func() HostPrivileges { return HostPrivileges{EUID: 501} },
		SocketProbe:   func(string) bool { return false },
		TCPProbe:      func(string) bool { return false },
		LookPath:      func(name string) (string, error) { return "/usr/bin/" + name, nil },
		TrustedPath:   func() []string { return []string{"/usr/bin"} },
	})
	if report.Platform != "darwin/arm64" {
		t.Fatalf("Platform = %q, want darwin/arm64", report.Platform)
	}
	if len(report.Notes) == 0 || report.Notes[0] != "secret_refs are not resolved (--no-resolve)" {
		t.Fatalf("unexpected notes: %+v", report.Notes)
	}
}
