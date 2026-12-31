// Tests validation and resolution of environment, file, helper, and Keychain references.

package config

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/privfile"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

const testExecHelperEnv = "CVKE_TEST_EXEC_HELPER"

func TestExecHelperProcess(t *testing.T) {
	mode := os.Getenv(testExecHelperEnv)
	if mode == "" {
		return
	}
	switch mode {
	case "echo-secret":
		fmt.Print("exec-resolved-secret-value-987654321\n")
	case "echo-args":
		var args []string
		for i, a := range os.Args {
			if a == "--" {
				args = os.Args[i+1:]
				break
			}
		}
		fmt.Print(strings.Join(args, "|") + "\n")
	case "check-env":
		if v, ok := os.LookupEnv("AMBIENT_SECRET_SHOULD_NOT_LEAK"); ok {
			fmt.Fprintf(os.Stderr, "leaked=%s\n", v)
			os.Exit(2)
		}
		fmt.Print("env-is-clean-secret-12345\n")
	case "sleep":
		watch, err := net.Dial("tcp", os.Getenv(helperWatchEnv))
		if err != nil {
			os.Exit(4)
		}
		if _, err = fmt.Fprintln(watch, os.Getpid()); err != nil {
			os.Exit(4)
		}
		time.Sleep(30 * time.Second)
		watch.Close()
	case "exact-64k":
		fmt.Print(strings.Repeat("A", MaxExecOutputBytes))
	case "over-64k":
		fmt.Print(strings.Repeat("B", MaxExecOutputBytes+1024))
	case "print-env":
		name := os.Getenv("CVKE_TEST_PRINT_VAR")
		if v, ok := os.LookupEnv(name); ok {
			fmt.Print("value:" + v + "\n")
		} else {
			fmt.Print("unset:" + name + "\n")
		}
	case "print-cwd":
		wd, _ := os.Getwd()
		fmt.Print("helper-cwd:" + wd + "\n")
	case "orphan-holds-stdout":
		if err := spawnDetachedSleeper(); err != nil {
			os.Exit(5)
		}
		time.Sleep(30 * time.Second)
	case "empty":
	case "fail-stderr":
		fmt.Fprint(os.Stderr, "helper failed with token sk-or-v1-abcdefghijklmnopqrstuvwxyz123456\n")
		os.Exit(1)
	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		os.Exit(3)
	}
	os.Exit(0)
}

func TestSecretRefValidation(t *testing.T) {
	absFile := "/tmp/secret-key"
	absExec := "/usr/local/bin/helper"
	if runtime.GOOS == "windows" {
		absFile = "/C:/secrets/key"
		absExec = "/C:/Tools/helper.exe"
	}

	cases := []struct {
		name           string
		ref            SecretRef
		wantErr        bool
		wantSubstrings []string
		forbidSubstr   string
	}{
		{name: "empty", ref: "", wantErr: false},
		{name: "valid env", ref: "env://OPENROUTER_API_KEY"},
		{name: "invalid env name dash", ref: "env://OPENROUTER-KEY", wantErr: true, wantSubstrings: []string{"env://"}},
		{name: "invalid env name empty", ref: "env://", wantErr: true, wantSubstrings: []string{"env://"}},
		{name: "invalid env slash", ref: "env://FOO/BAR", wantErr: true},
		{name: "valid file", ref: SecretRef("file://" + absFile)},
		{name: "relative file", ref: "file://secrets/key", wantErr: true, wantSubstrings: []string{"absolute"}},
		{name: "dotdot file", ref: "file:///tmp/../etc/passwd", wantErr: true, wantSubstrings: []string{".."}},
		{name: "empty file", ref: "file://", wantErr: true},
		{name: "valid exec no args", ref: SecretRef("exec://" + absExec)},
		{name: "valid exec with args", ref: SecretRef("exec://" + absExec + "?arg=read&arg=vault%2Fkey")},
		{name: "relative exec", ref: "exec://helper?arg=get", wantErr: true, wantSubstrings: []string{"absolute"}},
		{name: "exec unknown query key", ref: SecretRef("exec://" + absExec + "?cmd=ls"), wantErr: true, wantSubstrings: []string{"arg"}},
		{name: "exec fragment rejected", ref: SecretRef("exec://" + absExec + "#frag"), wantErr: true},
		{name: "valid keychain", ref: "keychain://cvkeharness/openrouter"},
		{name: "keychain missing account", ref: "keychain://cvkeharness", wantErr: true, wantSubstrings: []string{"keychain://service/account"}},
		{name: "keychain empty account", ref: "keychain://cvkeharness/", wantErr: true},
		{name: "keychain empty service", ref: "keychain:///account", wantErr: true},
		{
			name:           "plaintext api key rejected without leaking value",
			ref:            "sk-or-v1-supersecretplaintext1234567890",
			wantErr:        true,
			wantSubstrings: []string{"plaintext", "0600", "file:///abs/path", "env://VAR"},
			forbidSubstr:   "supersecretplaintext",
		},
		{
			name:           "unsupported scheme",
			ref:            "vault://secret/data/openrouter",
			wantErr:        true,
			wantSubstrings: []string{"unsupported secret_ref scheme"},
			forbidSubstr:   "vault",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.ref.Validate()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Validate(%q) = nil, want error", tc.ref)
				}
				for _, sub := range tc.wantSubstrings {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q missing substring %q", err.Error(), sub)
					}
				}
				if tc.forbidSubstr != "" && strings.Contains(err.Error(), tc.forbidSubstr) {
					t.Errorf("error %q leaked plaintext secret %q", err.Error(), tc.forbidSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate(%q) unexpected error: %v", tc.ref, err)
			}
		})
	}
}

func TestResolveEnvRef(t *testing.T) {
	const secretVal = "env-unique-secret-xyz987654321"
	r := &Resolver{
		ready: true,
		lookupEnv: func(k string) (string, bool) {
			if k == "TEST_OPENROUTER_KEY" {
				return secretVal, true
			}
			if k == "EMPTY_KEY" {
				return "", true
			}
			return "", false
		},
	}

	got, err := r.Resolve(context.Background(), "env://TEST_OPENROUTER_KEY")
	if err != nil {
		t.Fatalf("Resolve(env) error: %v", err)
	}
	if got != secretVal {
		t.Fatalf("got %q, want %q", got, secretVal)
	}
	if masked := secrets.Mask("leaked " + secretVal); strings.Contains(masked, secretVal) {
		t.Fatalf("resolved env secret was not registered with secrets.RegisterLiteral: %q", masked)
	}

	if _, err := r.Resolve(context.Background(), "env://MISSING_KEY"); err == nil || !strings.Contains(err.Error(), "MISSING_KEY") {
		t.Fatalf("missing env error = %v, want error naming MISSING_KEY", err)
	}
	if _, err := r.Resolve(context.Background(), "env://EMPTY_KEY"); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty env error = %v, want empty error", err)
	}
}

func TestResolveFileRef(t *testing.T) {
	dir := t.TempDir()
	const secretVal = "file-unique-secret-abc123456789"

	okFile := filepath.Join(dir, "ok.key")
	if err := os.WriteFile(okFile, []byte(secretVal+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ref, err := formatFileRef(okFile)
	if err != nil {
		t.Fatalf("FormatFileRef: %v", err)
	}

	r := (&Config{}).SecretResolver()
	got, err := r.Resolve(context.Background(), ref)
	if runtime.GOOS == "windows" {
		if got != "" || err == nil || !strings.Contains(err.Error(), "expected an owner-only file DACL") {
			t.Fatalf("Resolve(inherited DACL) = (%q, %v), want owner-only DACL error", got, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("Resolve(file 0600) error: %v", err)
	}
	if got != secretVal {
		t.Fatalf("got %q, want %q (trailing newline should be trimmed)", got, secretVal)
	}
	if masked := secrets.Mask("hello " + secretVal); strings.Contains(masked, secretVal) {
		t.Fatalf("resolved file secret was not registered with secrets.RegisterLiteral: %q", masked)
	}

	roFile := filepath.Join(dir, "ro.key")
	if err := os.WriteFile(roFile, []byte(secretVal+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	roRef, err := formatFileRef(roFile)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.Resolve(context.Background(), roRef); err != nil || got != secretVal {
		t.Fatalf("Resolve(file 0400) = (%q, %v), want (%q, nil)", got, err, secretVal)
	}

	emptyFile := filepath.Join(dir, "empty.key")
	if err := os.WriteFile(emptyFile, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyRef, _ := formatFileRef(emptyFile)
	if _, err := r.Resolve(context.Background(), emptyRef); err == nil {
		t.Fatal("expected error for empty secret file")
	}

	bigFile := filepath.Join(dir, "big.key")
	if err := os.WriteFile(bigFile, []byte(strings.Repeat("x", MaxSecretFileBytes+10)), 0o600); err != nil {
		t.Fatal(err)
	}
	bigRef, _ := formatFileRef(bigFile)
	if _, err := r.Resolve(context.Background(), bigRef); err == nil {
		t.Fatal("expected error for oversized secret file")
	}

	if runtime.GOOS != "windows" {
		looseFile := filepath.Join(dir, "loose.key")
		if err := os.WriteFile(looseFile, []byte(secretVal), 0o644); err != nil {
			t.Fatal(err)
		}
		looseRef, _ := formatFileRef(looseFile)
		_, err := r.Resolve(context.Background(), looseRef)
		if err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("0644 secret file error = %v, want chmod 600 guidance", err)
		}
	}
}

func TestResolveFileWindowsOwnerOnly(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows file DACL check")
	}
	dir := t.TempDir()
	const secretVal = "windows-owner-only-secret-abc123"
	path := filepath.Join(dir, "keys", "a")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := privfile.Open(path, privfile.CreateNew)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(secretVal + "\r\n")); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	ref, err := formatFileRef(path)
	if err != nil {
		t.Fatal(err)
	}
	r := (&Config{}).SecretResolver()
	if got, err := r.Resolve(context.Background(), ref); err != nil || got != secretVal {
		t.Fatalf("Resolve(owner-only file) = (%q, %v), want (%q, nil)", got, err, secretVal)
	}

	inherited := filepath.Join(dir, "inherited.key")
	if err := os.WriteFile(inherited, []byte(secretVal), 0o600); err != nil {
		t.Fatal(err)
	}
	inheritedRef, err := formatFileRef(inherited)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(context.Background(), inheritedRef); err == nil || !strings.Contains(err.Error(), "expected an owner-only file DACL") {
		t.Fatalf("Resolve(inherited DACL) error = %v, want owner-only DACL error", err)
	}
}

func TestResolveExecRef(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("exec:// references are refused on Windows")
	}
	testBin, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}

	makeRef := func(extraArgs ...string) SecretRef {
		t.Helper()
		argv := append([]string{testBin, "-test.run=^TestExecHelperProcess$"}, extraArgs...)
		ref, err := formatExecRef(argv)
		if err != nil {
			t.Fatalf("FormatExecRef: %v", err)
		}
		return ref
	}

	helperResolver := func(mode string, timeout time.Duration) *Resolver {
		return helperTestResolver(nil, mode, timeout)
	}

	t.Run("success and literal registration", func(t *testing.T) {
		r := helperResolver("echo-secret", helperDeadline)
		got, err := r.Resolve(context.Background(), makeRef())
		if err != nil {
			t.Fatalf("Resolve(exec) error: %v", err)
		}
		const want = "exec-resolved-secret-value-987654321"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		if masked := secrets.Mask("out=" + want); strings.Contains(masked, want) {
			t.Fatalf("exec secret not registered with secrets.RegisterLiteral: %q", masked)
		}
	})

	t.Run("fixed argv preserves spaces and shell metacharacters", func(t *testing.T) {
		r := helperResolver("echo-args", helperDeadline)
		ref := makeRef("--", "hello world", "$(id)", "; rm -rf /", "$HOME")
		got, err := r.Resolve(context.Background(), ref)
		if err != nil {
			t.Fatalf("Resolve(exec args) error: %v", err)
		}
		want := "hello world|$(id)|; rm -rf /|$HOME"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("ambient secrets scrubbed from exec env", func(t *testing.T) {
		t.Setenv("AMBIENT_SECRET_SHOULD_NOT_LEAK", "top-secret-ambient-val")
		r := helperResolver("check-env", helperDeadline)
		got, err := r.Resolve(context.Background(), makeRef())
		if err != nil {
			t.Fatalf("Resolve(check-env) error: %v", err)
		}
		if got != "env-is-clean-secret-12345" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("timeout enforced", func(t *testing.T) {
		listener := watchHelper(t)
		r := helperTestResolver(&Config{}, "sleep", 2*time.Second, helperWatchEnv+"="+listener.Addr().String())
		_, err := r.Resolve(t.Context(), makeRef())
		conn, _ := acceptHelper(t, listener)
		if err == nil {
			t.Fatal("expected timeout error")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "timed out") && !strings.Contains(strings.ToLower(err.Error()), "timeout") {
			t.Errorf("error %q should mention timeout", err.Error())
		}
		expectHelperExit(t, conn)
	})

	t.Run("exact 64 KiB succeeds", func(t *testing.T) {
		r := helperResolver("exact-64k", helperDeadline)
		got, err := r.Resolve(context.Background(), makeRef())
		if err != nil {
			t.Fatalf("exact 64 KiB failed: %v", err)
		}
		if len(got) != MaxExecOutputBytes {
			t.Fatalf("len = %d, want %d", len(got), MaxExecOutputBytes)
		}
	})

	t.Run("over 64 KiB rejected", func(t *testing.T) {
		r := helperResolver("over-64k", helperDeadline)
		_, err := r.Resolve(context.Background(), makeRef())
		if err == nil {
			t.Fatal("expected 64 KiB cap error")
		}
		if !strings.Contains(err.Error(), "64 KiB") {
			t.Errorf("error %q should mention 64 KiB cap", err.Error())
		}
	})

	t.Run("non-zero exit masks stderr", func(t *testing.T) {
		r := helperResolver("fail-stderr", helperDeadline)
		_, err := r.Resolve(context.Background(), makeRef())
		if err == nil {
			t.Fatal("expected error")
		}
		if strings.Contains(err.Error(), "sk-or-v1-abcdefghijklmnopqrstuvwxyz123456") {
			t.Fatalf("exec stderr leaked secret: %v", err)
		}
	})
}

func TestResolveKeychainPlatform(t *testing.T) {
	r := (&Config{}).SecretResolver()
	_, err := r.Resolve(context.Background(), "keychain://cvkeharness-nonexistent-test/acct")
	if err == nil {
		t.Fatal("expected error for nonexistent or unsupported keychain entry")
	}
	if runtime.GOOS != "darwin" {
		if !strings.Contains(strings.ToLower(err.Error()), "unsupported") && !strings.Contains(strings.ToLower(err.Error()), "macos") {
			t.Fatalf("non-darwin keychain error = %q, want unsupported/macOS message", err.Error())
		}
	}
}

func TestValidateFileSecretValue(t *testing.T) {
	for _, rejected := range []string{
		"",
		"\r\n",
		"12345",
		"12345\n",
		"REDACTED",
		"REDACTED\r\n",
		strings.Repeat("x", MaxSecretFileBytes+1),
	} {
		if err := ValidateFileSecretValue(rejected); err == nil {
			t.Errorf("ValidateFileSecretValue(len=%d) = nil, want error", len(rejected))
		}
	}
	for _, accepted := range []string{
		"123456",
		"redacted",
		"REDACTED-extended",
		strings.Repeat("y", MaxSecretFileBytes),
	} {
		if err := ValidateFileSecretValue(accepted); err != nil {
			t.Errorf("ValidateFileSecretValue(len=%d) = %v, want nil", len(accepted), err)
		}
	}
}

func TestResolveEnvTrimsTrailingLineBreaks(t *testing.T) {
	const secretVal = "env-trailing-newline-secret-0123456789"
	r := &Resolver{
		ready: true,
		lookupEnv: func(k string) (string, bool) {
			switch k {
			case "LF_KEY":
				return secretVal + "\n", true
			case "CRLF_KEY":
				return secretVal + "\r\n\r\n", true
			case "NEWLINE_ONLY":
				return "\r\n", true
			}
			return "", false
		},
	}
	for _, name := range []string{"LF_KEY", "CRLF_KEY"} {
		if got, err := r.Resolve(context.Background(), SecretRef("env://"+name)); err != nil || got != secretVal {
			t.Errorf("Resolve(env://%s) = (%q, %v), want the value without line breaks", name, got, err)
		}
	}
	if _, err := r.Resolve(context.Background(), "env://NEWLINE_ONLY"); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("a variable holding only a line break resolved: %v", err)
	}
}
