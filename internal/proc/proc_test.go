package proc

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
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

func TestSudoArgv(t *testing.T) {
	tests := []struct {
		name string
		tier Tier
		in   []string
		want []string
		err  bool
	}{
		{"not sudo", TierA, []string{"/bin/ls", "-S"}, []string{"/bin/ls", "-S"}, false},
		{"insert -n", TierB, []string{"/usr/bin/sudo", "systemctl", "restart", "x"}, []string{"/usr/bin/sudo", "-n", "systemctl", "restart", "x"}, false},
		{"already -n", TierB, []string{"sudo", "-n", "apt", "update"}, []string{"sudo", "-n", "apt", "update"}, false},
		{"-n in cluster", TierB, []string{"sudo", "-nu", "root", "id"}, []string{"sudo", "-nu", "root", "id"}, false},
		{"long non-interactive", TierB, []string{"sudo", "--non-interactive", "id"}, []string{"sudo", "--non-interactive", "id"}, false},
		{"user value not parsed as flags", TierB, []string{"sudo", "-u", "-Sx", "id"}, []string{"sudo", "-n", "-u", "-Sx", "id"}, false},
		{"attached value", TierB, []string{"sudo", "-uroot", "id"}, []string{"sudo", "-n", "-uroot", "id"}, false},
		{"long value", TierB, []string{"sudo", "--user=root", "-E", "id"}, []string{"sudo", "-n", "--user=root", "-E", "id"}, false},
		{"command flags untouched", TierB, []string{"sudo", "--", "ls", "-S"}, []string{"sudo", "-n", "--", "ls", "-S"}, false},
		{"tier A denied", TierA, []string{"sudo", "-n", "id"}, nil, true},
		{"stdin password", TierB, []string{"sudo", "-S", "id"}, nil, true},
		{"askpass in cluster", TierB, []string{"sudo", "-nA", "id"}, nil, true},
		{"shell", TierB, []string{"sudo", "-s", "id"}, nil, true},
		{"login", TierB, []string{"sudo", "--login"}, nil, true},
		{"edit", TierB, []string{"sudo", "-e", "/etc/hosts"}, nil, true},
		{"sudoedit", TierB, []string{"/usr/bin/sudoedit", "/etc/hosts"}, nil, true},
		{"background", TierB, []string{"sudo", "-b", "id"}, nil, true},
		{"unknown option", TierB, []string{"sudo", "--bogus", "id"}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SudoArgv(tt.tier, tt.in)
			if tt.err {
				if !errors.Is(err, ErrSudoDenied) {
					t.Fatalf("err = %v, want ErrSudoDenied", err)
				}
				return
			}
			if err != nil || !slices.Equal(got, tt.want) {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
		})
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
		"HOME": "/home/op", "LANG": "C.UTF-8", "PATH": "/evil:.",
		"LD_PRELOAD": "/tmp/x.so", "DYLD_INSERT_LIBRARIES": "/tmp/x.dylib",
		"AWS_SECRET_ACCESS_KEY": "s3cr3t", "GIT_DIR": "/x", "SSH_AUTH_SOCK": "/s",
		"DOCKER_HOST": "unix:///var/run/docker.sock", "API_TOKEN": "tok",
		"OPS_REGION": "eu", "TMPDIR": "/shared",
	}
	lookup := func(k string) (string, bool) { v, ok := parent[k]; return v, ok }
	opts := EnvOptions{
		Passthrough: []string{"OPS_REGION", "DOCKER_HOST", "MISSING"},
		Scrub:       []string{"API_TOKEN", "LANG"},
		TempRoot:    t.TempDir(),
		LookupEnv:   lookup,
	}
	for _, tc := range []struct {
		tier    Tier
		present []string
	}{
		{TierA, nil},
		{TierB, []string{"OPS_REGION", "DOCKER_HOST"}},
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
		if m[envKey("HOME")] != "/home/op" && os.PathSeparator == '/' {
			t.Errorf("tier %s HOME missing", tc.tier)
		}
		for _, k := range []string{"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "AWS_SECRET_ACCESS_KEY",
			"GIT_DIR", "SSH_AUTH_SOCK", "API_TOKEN", "LANG", "MISSING"} {
			if _, ok := m[envKey(k)]; ok {
				t.Errorf("tier %s leaked %s", tc.tier, k)
			}
		}
		for _, k := range []string{"OPS_REGION", "DOCKER_HOST"} {
			_, ok := m[envKey(k)]
			if want := slices.Contains(tc.present, k); ok != want {
				t.Errorf("tier %s %s present=%v want %v", tc.tier, k, ok, want)
			}
		}
		if err := env.Cleanup(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(env.TempDir); !os.IsNotExist(err) {
			t.Errorf("TempDir not removed: %v", err)
		}
	}
}

func TestEnvPassthroughDenied(t *testing.T) {
	for _, name := range []string{"API_TOKEN", "PATH", "TMPDIR", "TEMP", "LD_PRELOAD", "DYLD_LIBRARY_PATH", "A=B", ""} {
		_, err := Env(TierB, EnvOptions{Passthrough: []string{name}, Scrub: []string{"API_TOKEN"}, TempDir: t.TempDir()})
		if !errors.Is(err, ErrPassthroughDenied) {
			t.Errorf("passthrough %q: err = %v", name, err)
		}
	}
}

func TestEnvCallerTempDir(t *testing.T) {
	dir := t.TempDir()
	env, err := Env(TierA, EnvOptions{TempDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	_ = env.Cleanup()
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("caller-owned TempDir removed: %v", err)
	}
}

func TestRunRejectsWiredStdio(t *testing.T) {
	c := helperCmd(context.Background(), t, "emit", "x", "0")
	c.Stdout = os.Stderr
	if _, err := Run(context.Background(), Options{}, c); err == nil {
		t.Fatal("want error")
	}
}

func TestRunSimple(t *testing.T) {
	res, err := Run(context.Background(), Options{Timeout: 10 * time.Second},
		helperCmd(context.Background(), t, "emit", "hello", "7"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "hello" || res.ExitCode() != 7 || res.Stages[0].Err != nil || res.TimedOut {
		t.Fatalf("res = %+v", res)
	}
}
