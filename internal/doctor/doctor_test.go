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
	"time"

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

func privateTempHome(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	if !chainIsPrivate(base) {
		userHome, err := os.UserHomeDir()
		if err != nil {
			t.Skipf("no private temp home: %v", err)
		}
		base, err = os.MkdirTemp(userHome, ".cvkeharness-doctortest-")
		if err != nil {
			t.Skipf("no private temp home: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(base) })
		if !chainIsPrivate(base) {
			t.Skipf("neither temp nor home has a private ancestor chain")
		}
	}
	return base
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
	home := privateTempHome(t)
	keyPath := filepath.Join(home, config.DirName, "keys", "fileconn")
	const fileSecret = "file-secret-value-0123456789"
	if _, err := config.CreatePrivateFileIn(home, []string{config.DirName, "keys"}, "fileconn", []byte(fileSecret+"\n")); err != nil {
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
	home := privateTempHome(t)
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

func TestDoctorWebhookSecrets(t *testing.T) {
	t.Run("unset env", func(t *testing.T) {
		t.Setenv("CVKE_TEST_WEBHOOK_UNSET", "")
		if err := os.Unsetenv("CVKE_TEST_WEBHOOK_UNSET"); err != nil {
			t.Fatal(err)
		}
		home := privateTempHome(t)
		cfgDir := writeTestConfig(t, home, `version: 2
connections:
  local:
    name: Local
    provider: lmstudio
models:
  primary:
    connection: local
    model: local-model
notifications:
  webhook:
    url: https://hooks.example.com/cvke
    secret_ref: env://CVKE_TEST_WEBHOOK_UNSET
`)
		opts := stubOptions(home, cfgDir)
		opts.SkipHelpers = true
		report := Run(context.Background(), opts)
		c := findCheck(t, report, "secrets.notifications.webhook.secret_ref")
		if c.Status != StatusProblem || !strings.Contains(c.Message, "not set") {
			t.Fatalf("webhook env check = %+v, want StatusProblem containing 'not set'", c)
		}

		opts.NoResolve = true
		noRes := Run(context.Background(), opts)
		nc := findCheck(t, noRes, "secrets.notifications.webhook.secret_ref")
		if nc.Status != StatusOK || !strings.Contains(nc.Message, "--no-resolve") {
			t.Fatalf("webhook no-resolve check = %+v, want StatusOK with --no-resolve", nc)
		}
	})

	t.Run("keychain skipped", func(t *testing.T) {
		home := privateTempHome(t)
		cfgDir := writeTestConfig(t, home, `version: 2
connections:
  local:
    name: Local
    provider: lmstudio
models:
  primary:
    connection: local
    model: local-model
notifications:
  webhook:
    url: https://hooks.example.com/cvke
    secret_ref: keychain://cvke/webhook
`)
		opts := stubOptions(home, cfgDir)
		opts.SkipHelpers = true
		report := Run(context.Background(), opts)
		kc := findCheck(t, report, "secrets.notifications.webhook.secret_ref")
		if kc.Status != StatusWarning || !strings.Contains(kc.Message, "press v to check") {
			t.Fatalf("webhook keychain check = %+v, want StatusWarning containing 'press v to check'", kc)
		}
		if kc.Message != "keychain://cvke/webhook not checked; press v to check" {
			t.Fatalf("webhook keychain message = %q", kc.Message)
		}
	})

	t.Run("file resolves", func(t *testing.T) {
		home := privateTempHome(t)
		keyPath := filepath.Join(home, config.DirName, "keys", "webhook")
		const secretVal = "webhook-file-secret-0123456789"
		if _, err := config.CreatePrivateFileIn(home, []string{config.DirName, "keys"}, "webhook", []byte(secretVal+"\n")); err != nil {
			t.Fatal(err)
		}
		fileSlash := filepath.ToSlash(keyPath)
		if !strings.HasPrefix(fileSlash, "/") {
			fileSlash = "/" + fileSlash
		}
		cfgDir := writeTestConfig(t, home, `version: 2
connections:
  local:
    name: Local
    provider: lmstudio
models:
  primary:
    connection: local
    model: local-model
notifications:
  webhook:
    url: https://hooks.example.com/cvke
    secret_ref: file://`+fileSlash+`
`)
		opts := stubOptions(home, cfgDir)
		opts.SkipHelpers = true
		report := Run(context.Background(), opts)
		fc := findCheck(t, report, "secrets.notifications.webhook.secret_ref")
		if fc.Status != StatusOK || !strings.Contains(fc.Message, "resolves") || strings.Contains(fc.Message, secretVal) {
			t.Fatalf("webhook file check = %+v, want StatusOK resolving without secret value", fc)
		}
	})
}

func TestDoctorWindowsFileSecretNextStep(t *testing.T) {
	home := privateTempHome(t)
	missingPath := filepath.Join(home, config.DirName, "keys", "missing")
	fileSlash := filepath.ToSlash(missingPath)
	if !strings.HasPrefix(fileSlash, "/") {
		fileSlash = "/" + fileSlash
	}
	cfgDir := writeTestConfig(t, home, `version: 2
connections:
  fileconn:
    name: FileConn
    provider: openai
    api_key: file://`+fileSlash+`
models:
  primary:
    connection: fileconn
    model: gpt-5
`)
	opts := stubOptions(home, cfgDir)
	opts.OS = "windows"
	opts.SkipHelpers = true
	report := Run(context.Background(), opts)
	c := findCheck(t, report, "secrets.connections.fileconn.api_key")
	if c.Status != StatusProblem {
		t.Fatalf("file secret check = %+v, want StatusProblem", c)
	}
	want := "Ensure the secret file exists, is not empty, and is readable only by the current user."
	if c.NextStep != want {
		t.Fatalf("Windows file:// NextStep = %q, want %q", c.NextStep, want)
	}
	if strings.Contains(strings.ToLower(c.NextStep), "your") || strings.Contains(c.NextStep, "!") {
		t.Fatalf("NextStep violates copy rules: %q", c.NextStep)
	}
}

func acceptedWithin(t *testing.T, ln net.Listener, d time.Duration) int {
	t.Helper()
	n := 0
	for {
		if err := ln.(*net.TCPListener).SetDeadline(time.Now().Add(d)); err != nil {
			t.Fatal(err)
		}
		c, err := ln.Accept()
		if err != nil {
			return n
		}
		_ = c.Close()
		n++
	}
}

func TestSkipContainerTCPSendsNoConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener: %v", err)
	}
	defer ln.Close()
	home := t.TempDir()
	for _, skip := range []bool{false, true} {
		opts := stubOptions(home, filepath.Join(home, config.DirName))
		opts.TCPProbe = func(string) bool { return probeLocalTCP(ln.Addr().String()) }
		opts.SkipContainerTCP = skip
		report := Run(context.Background(), opts)
		if got := acceptedWithin(t, ln, 250*time.Millisecond); (got == 0) != skip {
			t.Fatalf("SkipContainerTCP=%v: listener accepted %d connection(s)", skip, got)
		}
		has := false
		for _, c := range report.Checks {
			has = has || c.ID == "sandbox.container_tcp"
		}
		if has == skip {
			t.Fatalf("SkipContainerTCP=%v: container TCP check present = %v", skip, has)
		}
	}
}

func TestSecretRowLabelsKeepCheckIDs(t *testing.T) {
	home := privateTempHome(t)
	cfgDir := writeTestConfig(t, home, `version: 2
connections:
  a:
    provider: openai
    api_key: env://KEY_A
  b:
    provider: openai
    api_key: env://KEY_B
  c:
    name: Work Anthropic
    provider: anthropic
    api_key: env://KEY_C
models:
  primary:
    connection: a
    model: gpt-5
security:
  version: 2
  profile: reasonable
notifications:
  webhook:
    url: https://hooks.example.invalid/notify
    secret_ref: env://KEY_W
tools:
  tavily_api_key: env://KEY_T
`)
	opts := stubOptions(home, cfgDir)
	opts.NoResolve = true
	report := Run(context.Background(), opts)

	want := map[string]string{
		"secrets.connections.a.api_key":            "OpenAI (a) API key",
		"secrets.connections.b.api_key":            "OpenAI (b) API key",
		"secrets.connections.c.api_key":            "Work Anthropic API key",
		"secrets.notifications.webhook.secret_ref": "Webhook secret",
		"secrets.tools.tavily_api_key":             "Tavily API key",
	}
	for id, wantName := range want {
		c := findCheck(t, report, id)
		if c.Name != wantName {
			t.Errorf("check %s Name = %q, want %q", id, c.Name, wantName)
		}
	}
}
