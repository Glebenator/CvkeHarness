package config

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

// Regression tests for the secret resolver findings (C1 file reads, C2, I2,
// I3, I5).

// helperTestResolver returns a resolver for cfg whose helpers also receive
// the test-helper mode variable (and extra, if given).
// helperDeadline is the helper timeout for tests that wait for a helper to
// finish: far longer than any run takes, so machine load cannot turn the
// start of a race-instrumented test binary into a timeout.
const helperDeadline = 10 * time.Minute

func helperTestResolver(cfg *Config, mode string, timeout time.Duration, extra ...string) *Resolver {
	r := cfg.SecretResolver()
	r.timeout = timeout
	r.extraEnv = append([]string{testExecHelperEnv + "=" + mode}, extra...)
	return r
}

func testBinary(t *testing.T) string {
	t.Helper()
	bin, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	return bin
}

func helperRef(t *testing.T, bin string, args ...string) SecretRef {
	t.Helper()
	ref, err := formatExecRef(append([]string{bin, "-test.run=^TestExecHelperProcess$"}, args...))
	if err != nil {
		t.Fatalf("formatExecRef: %v", err)
	}
	return ref
}

func skipNoExec(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("exec:// helpers fail closed on Windows (no trust verdict)")
	}
}

// C2: a helper an untrusted account could have replaced must not run.
func TestExecHelperInWritableDirRefused(t *testing.T) {
	skipNoExec(t)
	for _, mode := range []os.FileMode{0o775, 0o777} {
		base := privateDir(t)
		shared := filepath.Join(base, "shared-bin")
		mkdirMode(t, shared, mode)
		helper := filepath.Join(shared, "helper")
		copyFile(t, testBinary(t), helper, 0o755)

		r := helperTestResolver(&Config{}, "echo-secret", helperDeadline)
		_, err := r.Resolve(context.Background(), helperRef(t, helper))
		if err == nil {
			t.Fatalf("helper under a %04o directory ran", mode)
		}
		for _, want := range []string{"not trusted", shared, "chmod go-w"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err, want)
			}
		}
	}

	// A group-writable helper file itself is refused too.
	base := privateDir(t)
	helper := filepath.Join(base, "helper")
	copyFile(t, testBinary(t), helper, 0o775)
	r := helperTestResolver(&Config{}, "echo-secret", helperDeadline)
	if _, err := r.Resolve(context.Background(), helperRef(t, helper)); err == nil || !strings.Contains(err.Error(), "writable by group") {
		t.Fatalf("group-writable helper = %v, want refusal", err)
	}
}

// C2: helpers get proc.Env's environment minus the config's env:// names, a
// trusted PATH and a fixed working directory.
func TestExecHelperEnvironmentAndCwd(t *testing.T) {
	skipNoExec(t)
	cfg := &Config{Connections: map[string]Connection{
		"x": {Provider: "openai", APIKey: "env://LANG"},
	}}
	t.Setenv("LANG", "xx_SCRUBBED.UTF-8")
	sentinel := privateDir(t)
	t.Setenv("PATH", sentinel+string(os.PathListSeparator)+os.Getenv("PATH"))
	bin := testBinary(t) // before Chdir: os.Args[0] may be relative
	t.Chdir(privateDir(t))

	out, err := helperTestResolver(cfg, "print-env", helperDeadline, "CVKE_TEST_PRINT_VAR=LANG").Resolve(context.Background(), helperRef(t, bin))
	if err != nil {
		t.Fatalf("print LANG: %v", err)
	}
	if out != "unset:LANG" {
		t.Fatalf("helper saw LANG although env://LANG is referenced: %q", out)
	}

	// Without the env:// reference LANG is an ordinary locale variable.
	out, err = helperTestResolver(&Config{}, "print-env", helperDeadline, "CVKE_TEST_PRINT_VAR=LANG").Resolve(context.Background(), helperRef(t, bin))
	if err != nil || out != "value:xx_SCRUBBED.UTF-8" {
		t.Fatalf("LANG without env:// ref = (%q, %v)", out, err)
	}

	out, err = helperTestResolver(cfg, "print-env", helperDeadline, "CVKE_TEST_PRINT_VAR=PATH").Resolve(context.Background(), helperRef(t, bin))
	if err != nil {
		t.Fatalf("print PATH: %v", err)
	}
	if strings.Contains(out, sentinel) {
		t.Fatalf("helper inherited the ambient PATH: %q", out)
	}

	out, err = helperTestResolver(cfg, "print-cwd", helperDeadline).Resolve(context.Background(), helperRef(t, bin))
	if err != nil {
		t.Fatalf("print cwd: %v", err)
	}
	if out != "helper-cwd:/" {
		t.Fatalf("helper cwd = %q, want /", out)
	}
}

const helperWatchEnv = "CVKE_TEST_HELPER_WATCH"

func watchHelper(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func acceptHelper(t *testing.T, listener *net.TCPListener) (*net.TCPConn, int) {
	t.Helper()
	if err := listener.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err != nil {
		t.Fatalf("helper never reported readiness: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var pid int
	if _, err = fmt.Fscanln(conn, &pid); err != nil || pid <= 0 {
		t.Fatalf("invalid readiness signal (%d): %v", pid, err)
	}
	return conn, pid
}

func expectHelperExit(t *testing.T, conn *net.TCPConn) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("helper did not close its lifetime connection on exit: %v", err)
	}
}

func TestExecHelperTimeoutWithOrphanHoldingStdout(t *testing.T) {
	skipNoExec(t)
	listener := watchHelper(t)
	r := helperTestResolver(&Config{}, "orphan-holds-stdout", 2*time.Second, helperWatchEnv+"="+listener.Addr().String())
	_, err := r.Resolve(t.Context(), helperRef(t, testBinary(t)))
	conn, pid := acceptHelper(t, listener)
	orphan, findErr := os.FindProcess(pid)
	if findErr != nil {
		t.Fatal(findErr)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			orphan.Kill()
		}
	})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("Resolve = %v, want timeout", err)
	}
	conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err = conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("detached helper did not hold the connection open after Resolve: %v", err)
	}
	if err = orphan.Kill(); err != nil {
		t.Fatal(err)
	}
	stopped = true
	expectHelperExit(t, conn)
}

// I2: references are displayed as metadata only; errors never carry values.
func TestSecretRefDisplayAndErrorsCarryNoValues(t *testing.T) {
	const opaque = "opaque-vault-token-0123456789"
	ref := SecretRef("exec:///usr/local/bin/vault-helper?arg=read&arg=" + opaque)
	if err := ref.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	for _, shown := range []string{ref.SafeDisplay(), ref.String()} {
		if strings.Contains(shown, opaque) || !strings.Contains(shown, "vault-helper") || !strings.Contains(shown, "2 arguments hidden") {
			t.Fatalf("display = %q, want helper base name and hidden-argument count only", shown)
		}
	}
	cfg := &Config{Connections: map[string]Connection{"x": {Provider: "openai", APIKey: ref}}}
	masked, err := cfg.MaskedYAML()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(masked), opaque) {
		t.Fatalf("MaskedYAML printed an exec argument:\n%s", masked)
	}

	token := "ghp_" + strings.Repeat("A1b2C3d4", 5)[:36]
	if !secrets.PolicyTrigger(token) {
		t.Fatalf("test token %q is not recognised by PolicyTrigger", token)
	}
	inline := SecretRef("exec:///usr/local/bin/helper?arg=--token&arg=" + token)
	if err := inline.Validate(); err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "inline credential") {
		t.Fatalf("exec argv with an inline token: Validate = %v", err)
	}

	malformed := SecretRef("env://sk-or-v1-notavalidname-0123456789")
	if err := malformed.Validate(); err == nil || strings.Contains(err.Error(), "sk-or-v1") {
		t.Fatalf("malformed env ref error echoes the raw text: %v", err)
	}
	for _, raw := range []string{
		"exec:///usr/bin/helper?sk-or-v1-queryleak0123456789",
		"exec:///usr/bin/helper?arg=%zzsk-or-v1-escapeleak0123",
	} {
		if err := SecretRef(raw).Validate(); err == nil || strings.Contains(err.Error(), "leak") {
			t.Fatalf("Validate(%q) = %v; want an error without the raw text", raw, err)
		}
	}
}

// I2: a failing helper's stderr is never echoed.
func TestExecHelperFailureHidesStderr(t *testing.T) {
	skipNoExec(t)
	r := helperTestResolver(&Config{}, "fail-stderr", helperDeadline)
	_, err := r.Resolve(context.Background(), helperRef(t, testBinary(t), "--", "opaque-arg-not-shown-9876"))
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, forbidden := range []string{"helper failed with token", "sk-or-v1", "opaque-arg-not-shown"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("error %q contains %q", err, forbidden)
		}
	}
	for _, want := range []string{"status 1", "run it manually"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
}

// C1: file:// secrets are opened without following symlinks and only from
// trusted directories.
func TestSecretFileOpenedSafely(t *testing.T) {
	skipOnWindows(t)
	const value = "file-secret-value-safe-open-1234"
	r := (&Config{}).SecretResolver()
	resolve := func(p string) error {
		ref, err := formatFileRef(p)
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.Resolve(context.Background(), ref)
		return err
	}

	base := privateDir(t)
	realDir := filepath.Join(base, "secrets")
	mkdirMode(t, realDir, 0o700)
	realFile := filepath.Join(realDir, "key")
	writeMode(t, realFile, value, 0o600)
	if err := resolve(realFile); err != nil {
		t.Fatalf("plain secret file: %v", err)
	}

	link := filepath.Join(realDir, "link")
	if err := os.Symlink(realFile, link); err != nil {
		t.Fatal(err)
	}
	if err := resolve(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked secret file = %v, want symlink refusal", err)
	}

	dirLink := filepath.Join(base, "secrets-link")
	if err := os.Symlink(realDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if err := resolve(filepath.Join(dirLink, "key")); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("secret in a symlinked directory = %v, want symlink refusal", err)
	}

	shared := filepath.Join(base, "shared")
	mkdirMode(t, shared, 0o777)
	planted := filepath.Join(shared, "key")
	writeMode(t, planted, value, 0o600)
	if err := resolve(planted); err == nil || !strings.Contains(err.Error(), "chmod go-w") {
		t.Fatalf("secret in a world-writable directory = %v, want ancestor refusal", err)
	}
	nested := filepath.Join(shared, "private")
	mkdirMode(t, nested, 0o700)
	writeMode(t, filepath.Join(nested, "key"), value, 0o600)
	if err := resolve(filepath.Join(nested, "key")); err == nil || !strings.Contains(err.Error(), shared) {
		t.Fatalf("secret below a world-writable ancestor = %v, want refusal naming %s", err, shared)
	}
}

func copyFile(t *testing.T, src, dst string, mode os.FileMode) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, mode); err != nil {
		t.Fatal(err)
	}
}
