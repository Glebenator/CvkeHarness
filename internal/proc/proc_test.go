package proc

import (
	"context"
	"errors"
	"io"
	"os"
	"os/user"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCappedBuffer(t *testing.T) {
	b := NewCappedBuffer(5)
	for _, s := range []string{"ab", "cdef", "gh"} {
		if n, err := b.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", s, n, err)
		}
	}
	if got := string(b.Bytes()); got != "abcde" || !b.Truncated() || b.Total() != 8 {
		t.Fatalf("got %q truncated=%v total=%d", got, b.Truncated(), b.Total())
	}
}

func TestSudoFailure(t *testing.T) {
	for in, want := range map[string]error{
		"sudo: a password is required\n":                        ErrSudoPassword,
		"sudo: a terminal is required to read the password\n":   ErrSudoPassword,
		"sudo: no tty present and no askpass program specified": ErrSudoPassword,
		"E: Unable to locate package foo":                       nil,
	} {
		if got := SudoFailure([]byte(in)); got != want {
			t.Errorf("SudoFailure(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIsPrivilegeLauncherNames(t *testing.T) {
	for _, n := range []string{"sudo", "/usr/bin/sudo", "SUDO", "sudo.exe", "Sudo.EXE", "sudoedit",
		"doas", "/usr/bin/su", "pkexec", "run0", "runas.exe", "runuser", "sg", "newgrp", "ksu", "pfexec"} {
		if !IsPrivilegeLauncher(n) {
			t.Errorf("IsPrivilegeLauncher(%q) = false", n)
		}
	}
	for _, n := range []string{"ls", "/usr/bin/sudo-wrapper", "subl", "sum", "", "env"} {
		if IsPrivilegeLauncher(n) {
			t.Errorf("IsPrivilegeLauncher(%q) = true", n)
		}
	}
}

func envMap(vars []string) map[string]string {
	m := map[string]string{}
	for _, kv := range vars {
		k, v, _ := strings.Cut(kv, "=")
		m[envKey(k)] = v
	}
	return m
}

func TestEnvAllowlist(t *testing.T) {
	parent := map[string]string{
		"HOME": "/home/op", "USER": "op", "LANG": "C.UTF-8", "LC_ALL": "C", "PATH": "/evil:.",
		"LD_PRELOAD": "/tmp/x.so", "DYLD_INSERT_LIBRARIES": "/tmp/x.dylib",
		"AWS_SECRET_ACCESS_KEY": "s3cr3t", "GIT_DIR": "/x", "SSH_AUTH_SOCK": "/s",
		"DOCKER_HOST": "unix:///var/run/docker.sock", "API_TOKEN": "tok",
		"OPS_REGION": "eu", "TMPDIR": "/shared", "HTTPS_PROXY": "http://proxy:3128",
	}
	lookup := func(k string) (string, bool) { v, ok := parent[k]; return v, ok }
	opts := EnvOptions{
		Passthrough: []string{"OPS_REGION", "DOCKER_HOST", "HTTPS_PROXY", "MISSING"},
		Scrub:       []string{"API_TOKEN", "LANG"},
		TempRoot:    t.TempDir(),
		LookupEnv:   lookup,
	}
	u, uerr := user.Current()
	for _, tc := range []struct {
		tier     Tier
		present  []string
		warnings int
	}{
		{TierA, nil, 0},
		{TierB, []string{"OPS_REGION", "DOCKER_HOST", "HTTPS_PROXY"}, 2},
	} {
		env, err := Env(tc.tier, opts)
		if err != nil {
			t.Fatal(err)
		}
		m := envMap(env.Vars)
		if m[envKey("PATH")] != trustedPathEnv() {
			t.Errorf("tier %s PATH = %q", tc.tier, m["PATH"])
		}
		if tmp := m[envKey(tempVars[0])]; tmp != env.TempDir || tmp == "/shared" {
			t.Errorf("tier %s TMPDIR = %q, want %q", tc.tier, tmp, env.TempDir)
		}
		fi, err := os.Stat(env.TempDir)
		if err != nil || !fi.IsDir() || (fi.Mode().Perm() != 0o700 && os.PathSeparator == '/') {
			t.Errorf("tier %s TempDir %v %v", tc.tier, fi, err)
		}
		if os.PathSeparator == '/' {
			// HOME and USER describe the launch identity, not the parent env.
			if m["HOME"] == "/home/op" || m["USER"] == "op" {
				t.Errorf("tier %s HOME/USER copied from parent: %q %q", tc.tier, m["HOME"], m["USER"])
			}
			if uerr == nil && (m["HOME"] != u.HomeDir || m["USER"] != u.Username) {
				t.Errorf("tier %s HOME/USER = %q %q, want %q %q", tc.tier, m["HOME"], m["USER"], u.HomeDir, u.Username)
			}
		}
		if m[envKey("LC_ALL")] != "C" {
			t.Errorf("tier %s LC_ALL not inherited", tc.tier)
		}
		for _, k := range []string{"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "AWS_SECRET_ACCESS_KEY",
			"GIT_DIR", "SSH_AUTH_SOCK", "API_TOKEN", "LANG", "MISSING"} {
			if _, ok := m[envKey(k)]; ok {
				t.Errorf("tier %s leaked %s", tc.tier, k)
			}
		}
		for _, k := range []string{"OPS_REGION", "DOCKER_HOST", "HTTPS_PROXY"} {
			_, ok := m[envKey(k)]
			if want := slices.Contains(tc.present, k); ok != want {
				t.Errorf("tier %s %s present=%v want %v", tc.tier, k, ok, want)
			}
		}
		if len(env.Warnings) != tc.warnings {
			t.Errorf("tier %s warnings = %q, want %d", tc.tier, env.Warnings, tc.warnings)
		}
		if err := env.Cleanup(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(env.TempDir); !os.IsNotExist(err) {
			t.Errorf("TempDir not removed: %v", err)
		}
	}
}

func TestEnvNeverNil(t *testing.T) {
	// Scrubbing every inheritable variable still yields a non-nil list (a
	// nil Env makes exec inherit the whole parent environment).
	env, err := Env(TierA, EnvOptions{TempRoot: t.TempDir(), Scrub: inheritVars,
		LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	defer env.Cleanup()
	if env.Vars == nil {
		t.Fatal("Env returned a nil Vars slice")
	}
}

func TestEnvScrubManagedRejected(t *testing.T) {
	for _, n := range managedNames() {
		if _, err := Env(TierA, EnvOptions{Scrub: []string{n}, TempRoot: t.TempDir()}); err == nil {
			t.Errorf("Scrub %q accepted", n)
		}
	}
}

func TestValidatePassthrough(t *testing.T) {
	denied := []string{
		"API_TOKEN", "PATH", "TMPDIR", "TEMP", "TMP", "LD_PRELOAD", "DYLD_LIBRARY_PATH", "A=B", "", "1X", "A B",
		"BASH_ENV", "ENV", "IFS", "PROMPT_COMMAND", "PS4", "SHELLOPTS", "BASHOPTS", "CDPATH", "GLOBIGNORE",
		"PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PERL5LIB", "PERL5OPT", "RUBYLIB", "RUBYOPT",
		"NODE_OPTIONS", "NODE_PATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
		"GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_EXEC_PATH", "GIT_CONFIG", "GIT_CONFIG_GLOBAL",
		"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_EDITOR", "GIT_DIR",
		"SSH_ASKPASS", "SUDO_ASKPASS", "PAGER", "EDITOR", "VISUAL", "LESSOPEN", "LESSCLOSE",
		"BASH_FUNC_x%%", "BASH_FUNC_x", "bash_env", "Node_Options", "GCONV_PATH",
	}
	denied = append(denied, identityNames...)
	denied = append(denied, fixedNames...)
	for _, n := range denied {
		if _, err := ValidatePassthrough([]string{n}, []string{"API_TOKEN"}); !errors.Is(err, ErrPassthroughDenied) {
			t.Errorf("%q: err = %v, want ErrPassthroughDenied", n, err)
		}
	}
	warned := []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "no_proxy",
		"DOCKER_HOST", "KUBECONFIG", "SSH_AUTH_SOCK", "PODMAN_HOST"}
	for _, n := range warned {
		w, err := ValidatePassthrough([]string{n}, nil)
		if err != nil || len(w) != 1 || !strings.HasPrefix(w[0], n+": ") {
			t.Errorf("%q: warnings %q err %v", n, w, err)
		}
	}
	for _, n := range []string{"OPS_REGION", "GIT_AUTHOR_NAME", "GIT_COMMITTER_EMAIL", "AWS_REGION"} {
		if w, err := ValidatePassthrough([]string{n}, nil); err != nil || len(w) != 0 {
			t.Errorf("%q: warnings %q err %v", n, w, err)
		}
	}
	// Every bad name is reported, not just the first.
	_, err := ValidatePassthrough([]string{"BASH_ENV", "OK", "PAGER"}, nil)
	if err == nil || !strings.Contains(err.Error(), "BASH_ENV") || !strings.Contains(err.Error(), "PAGER") {
		t.Errorf("joined error = %v", err)
	}
}

func TestEnvPassthroughDenied(t *testing.T) {
	for _, name := range []string{"API_TOKEN", "PATH", "TMPDIR", "LD_PRELOAD", "BASH_ENV", "GIT_SSH_COMMAND", "A=B", ""} {
		_, err := Env(TierB, EnvOptions{Passthrough: []string{name}, Scrub: []string{"API_TOKEN"}, TempRoot: t.TempDir()})
		if !errors.Is(err, ErrPassthroughDenied) {
			t.Errorf("passthrough %q: err = %v", name, err)
		}
	}
}

func TestRunRejectsWiredStdio(t *testing.T) {
	c := helperCmd(context.Background(), t, "emit", "x", "0")
	c.Stdout = os.Stderr
	if _, err := Run(context.Background(), Options{Tier: TierA}, c); err == nil {
		t.Fatal("want error")
	}
}

func TestRunRejectsNilEnv(t *testing.T) {
	c := helperCmd(context.Background(), t, "emit", "x", "0")
	c.Env = nil
	if _, err := Run(context.Background(), Options{Tier: TierA}, c); !errors.Is(err, ErrNoEnv) {
		t.Fatalf("Run: err = %v, want ErrNoEnv", err)
	}
	c = helperCmd(context.Background(), t, "emit", "x", "0")
	c.Env = nil
	if err := Harden(TierA, c).Start(); !errors.Is(err, ErrNoEnv) || c.Process != nil {
		t.Fatalf("Start: err = %v, process %v", err, c.Process)
	}
}

func TestRunRejectsUnknownTier(t *testing.T) {
	if _, err := Run(context.Background(), Options{}, helperCmd(context.Background(), t, "emit", "x", "0")); err == nil {
		t.Fatal("empty tier accepted")
	}
}

func TestRunSimple(t *testing.T) {
	res, err := Run(context.Background(), Options{Tier: TierA, Timeout: testDeadline},
		helperCmd(context.Background(), t, "emit", "hello", "7"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "hello" || res.ExitCode() != 7 || res.Stages[0].Err != nil || res.TimedOut {
		t.Fatalf("res = %+v", res)
	}
}

func TestStdinReaderNeverStallsTimeout(t *testing.T) {
	// A reader that never returns must not hold Run past its timeout.
	// If the reader held Run, it would never return (nothing ever writes),
	// so returning at all is the check; no clock is read.
	pr, pw := io.Pipe()
	defer pw.Close()
	res, err := Run(context.Background(), Options{Tier: TierA, Stdin: pr, Timeout: 100 * time.Millisecond},
		helperCmd(context.Background(), t, "cat"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut {
		t.Fatalf("res %+v, want timed out", res)
	}
}

func TestStdinFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("from file\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Options{Tier: TierA, Stdin: f, Timeout: testDeadline},
		helperCmd(context.Background(), t, "upper", "0"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "FROM FILE\n" {
		t.Fatalf("stdout %q", res.Stdout)
	}
}

func TestStartKillNoRace(t *testing.T) {
	// Run under -race: Kill reads the process while Start publishes it.
	p := Harden(TierA, helperCmd(context.Background(), t, "sleep"))
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = p.Kill()
			}
		}
	}()
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()
	done := make(chan error, 1)
	go func() { done <- p.Wait() }()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("Wait did not return after Kill")
	}
}
