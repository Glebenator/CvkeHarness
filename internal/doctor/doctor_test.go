// Tests doctor line shortening, loopback TCP probing, tilde formatting, and no-resolve notes.

package doctor

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/privfile"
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

func writeTestConfig(t *testing.T, home, body string) string {
	t.Helper()
	cfgDir := filepath.Join(home, config.DirName)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.PathIn(cfgDir), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgDir
}

func stubOptions(home, cfgDir string) Options {
	return Options{
		ConfigDir:     cfgDir,
		HomeDir:       home,
		OS:            "darwin",
		Arch:          "arm64",
		SandboxStatus: func() sandbox.Status { return sandbox.Status{Available: true, Mechanism: "seatbelt"} },
		Privileges:    func() HostPrivileges { return HostPrivileges{EUID: 501} },
		SocketProbe:   func(string) bool { return false },
		TCPProbe:      func(string) bool { return false },
		LookPath:      func(name string) (string, error) { return "/usr/bin/" + name, nil },
		TrustedPath:   func() []string { return []string{"/usr/bin"} },
	}
}

func findCheck(t *testing.T, report Report, id string) Check {
	t.Helper()
	for _, c := range report.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q not found in %+v", id, report.Checks)
	return Check{}
}

func TestDoctorSkipHelpersResolvesEnv(t *testing.T) {
	t.Setenv("CVKE_TEST_UNSET", "")
	if err := os.Unsetenv("CVKE_TEST_UNSET"); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	keyPath := filepath.Join(home, config.DirName, "keys", "fileconn")
	const fileSecret = "file-secret-value-0123456789"
	if err := privfile.WriteFile(keyPath, []byte(fileSecret+"\n")); err != nil {
		t.Fatal(err)
	}
	fileSlash := filepath.ToSlash(keyPath)
	if !strings.HasPrefix(fileSlash, "/") {
		fileSlash = "/" + fileSlash
	}
	cfgDir := writeTestConfig(t, home, `version: 2
connections:
  openrouter:
    name: OpenRouter
    provider: openrouter
    api_key: env://CVKE_TEST_UNSET
  fileconn:
    name: FileConn
    provider: openai
    api_key: file://`+fileSlash+`
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
`)
	opts := stubOptions(home, cfgDir)
	opts.SkipHelpers = true
	report := Run(context.Background(), opts)
	c := findCheck(t, report, "secrets.connections.openrouter.api_key")
	if c.Status != StatusProblem || !strings.Contains(c.Message, "not set") {
		t.Fatalf("secret check = %+v, want StatusProblem containing 'not set'", c)
	}
	fc := findCheck(t, report, "secrets.connections.fileconn.api_key")
	if fc.Status != StatusOK || !strings.Contains(fc.Message, "resolves") || strings.Contains(fc.Message, fileSecret) {
		t.Fatalf("file secret check = %+v, want StatusOK resolving without secret value", fc)
	}

	opts.NoResolve = true
	noRes := Run(context.Background(), opts)
	nc := findCheck(t, noRes, "secrets.connections.openrouter.api_key")
	if nc.Status != StatusOK || !strings.Contains(nc.Message, "--no-resolve") {
		t.Fatalf("no-resolve check = %+v, want StatusOK with --no-resolve", nc)
	}
}

func TestDoctorSkipHelpersLeavesKeychain(t *testing.T) {
	home := t.TempDir()
	execLine := ""
	marker := filepath.Join(home, "ran")
	if runtime.GOOS != "windows" {
		helper := filepath.Join(home, "helper.sh")
		if err := os.WriteFile(helper, []byte("#!/bin/sh\n: > '"+marker+"'\necho helper-secret-0123456789\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		execLine = "  helper:\n    name: Helper\n    provider: openai\n    api_key: exec://" + helper + "\n"
	}
	cfgDir := writeTestConfig(t, home, `version: 2
connections:
  openrouter:
    name: OpenRouter
    provider: openrouter
    api_key: keychain://a/b
`+execLine+`models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
`)
	opts := stubOptions(home, cfgDir)
	opts.SkipHelpers = true
	report := Run(context.Background(), opts)
	kc := findCheck(t, report, "secrets.connections.openrouter.api_key")
	if kc.Status != StatusWarning || !strings.Contains(kc.Message, "press v to check") {
		t.Fatalf("keychain check = %+v, want StatusWarning containing 'press v to check'", kc)
	}
	if kc.Message != "keychain://a/b not checked; press v to check" {
		t.Fatalf("keychain message = %q", kc.Message)
	}
	if execLine != "" {
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("SkipHelpers ran the exec:// helper")
		}
		ec := findCheck(t, report, "secrets.connections.helper.api_key")
		if ec.Status != StatusWarning || !strings.Contains(ec.Message, "press v to check") {
			t.Fatalf("exec check = %+v, want StatusWarning containing 'press v to check'", ec)
		}
	}
}
