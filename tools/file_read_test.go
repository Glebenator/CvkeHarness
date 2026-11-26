package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// readFixture is a fake home with protected state next to an ordinary tree.
type readFixture struct {
	home, work string
	cfg        ReadConfig
}

func newReadFixture(t *testing.T) readFixture {
	t.Helper()
	base := t.TempDir()
	f := readFixture{home: filepath.Join(base, "home"), work: filepath.Join(base, "work")}
	writeFile(t, filepath.Join(f.home, ".ssh", "id_ed25519"), "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n")
	writeFile(t, filepath.Join(f.home, ".cvkeharness", "hmac.key"), "STATE KEY\n")
	writeFile(t, filepath.Join(f.work, "app.conf"), "listen 80\nserver_name example\n")
	f.cfg = ReadConfig{Home: f.home, WorkDir: f.work, OutputBytes: 4096}
	return f
}

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func args(t *testing.T, v map[string]any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func settings(effects []securitypolicy.Effect) []string {
	var out []string
	for _, e := range effects {
		out = append(out, e.Setting)
	}
	return out
}

func TestFileReadEffects(t *testing.T) {
	f := newReadFixture(t)
	tool := newTool(t, NewFileRead, f.cfg)
	cases := []struct {
		name string
		args string
		want []string
	}{
		{"plain", `{"path":"app.conf"}`, []string{securitypolicy.SettingReadCommands}},
		{"home ssh", `{"path":"~/.ssh/id_ed25519"}`, []string{securitypolicy.SettingReadCommands, securitypolicy.SettingCredentialAccess}},
		{"state dir", `{"path":"~/.cvkeharness/hmac.key"}`, []string{securitypolicy.SettingReadCommands, securitypolicy.SettingCredentialAccess}},
		{"dot-dot to ssh", `{"path":"../home/.ssh/id_ed25519"}`, []string{securitypolicy.SettingReadCommands, securitypolicy.SettingCredentialAccess}},
		{"env file", `{"path":"deploy/.env"}`, []string{securitypolicy.SettingReadCommands, securitypolicy.SettingCredentialAccess}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			effects, err := tool.Effects(json.RawMessage(tc.args))
			if err != nil {
				t.Fatal(err)
			}
			if got := settings(effects); fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("settings = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFileReadMalformedArgsFailClosed(t *testing.T) {
	f := newReadFixture(t)
	tool := newTool(t, NewFileRead, f.cfg)
	for _, raw := range []string{
		``, `null`, `[]`, `"x"`, `{}`, `{"path":""}`,
		`{"path":"a","unknown":1}`,
		`{"path":"a"} {"path":"b"}`,
		`{"path":"a","tail_lines":5,"start_line":1}`,
		`{"path":"a","start_line":5,"end_line":2}`,
		`{"path":"a","start_line":-1}`,
		`{"path":"a","tail_lines":999999}`,
		`{"path":"~root/.ssh/id_rsa"}`,
		`{"path":"a\nb"}`,
		`{"path":"a\u0000b"}`,
	} {
		if effects, err := tool.Effects(json.RawMessage(raw)); err == nil {
			t.Errorf("Effects(%s) = %v, want error", raw, effects)
		}
		if _, err := tool.Run(context.Background(), json.RawMessage(raw)); err == nil {
			t.Errorf("Run(%s) succeeded", raw)
		}
	}
}

func TestFileReadModes(t *testing.T) {
	f := newReadFixture(t)
	var lines []string
	for i := 1; i <= 50; i++ {
		lines = append(lines, fmt.Sprintf("line %02d", i))
	}
	writeFile(t, filepath.Join(f.work, "fifty.txt"), strings.Join(lines, "\n")+"\n")
	tool := newTool(t, NewFileRead, f.cfg)
	cases := []struct {
		name          string
		args          map[string]any
		has, hasNot   []string
		wantTruncated bool
	}{
		{"whole", map[string]any{"path": "fifty.txt"}, []string{"line 01", "line 50", "lines 1-50"}, nil, false},
		{"range", map[string]any{"path": "fifty.txt", "start_line": 10, "end_line": 12}, []string{"line 10", "line 12", "lines 10-12"}, []string{"line 09", "line 13"}, false},
		{"open range", map[string]any{"path": "fifty.txt", "start_line": 49}, []string{"line 49", "line 50"}, []string{"line 48"}, false},
		{"past end", map[string]any{"path": "fifty.txt", "start_line": 99}, []string{"no lines at or after line 99"}, nil, false},
		{"tail", map[string]any{"path": "fifty.txt", "tail_lines": 3}, []string{"line 48", "line 50", "last 3 lines"}, []string{"line 47"}, false},
		{"byte cap", map[string]any{"path": "fifty.txt", "max_bytes": 120}, []string{"line 01", "[output truncated]"}, []string{"line 50"}, true},
		{"tail byte cap keeps newest", map[string]any{"path": "fifty.txt", "tail_lines": 50, "max_bytes": 120}, []string{"line 50"}, []string{"line 01"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := tool.Run(context.Background(), args(t, tc.args))
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tc.has {
				if !strings.Contains(res.Output, s) {
					t.Errorf("output lacks %q:\n%s", s, res.Output)
				}
			}
			for _, s := range tc.hasNot {
				if strings.Contains(res.Output, s) {
					t.Errorf("output has %q:\n%s", s, res.Output)
				}
			}
			if res.Truncated != tc.wantTruncated {
				t.Errorf("Truncated = %v, want %v", res.Truncated, tc.wantTruncated)
			}
			if max, ok := tc.args["max_bytes"].(int); ok {
				_, body, _ := strings.Cut(res.Output, "\n")
				if body = strings.TrimSuffix(body, truncationNote); len(body) > max {
					t.Errorf("content %d bytes exceeds max_bytes %d", len(body), max)
				}
			}
		})
	}
}

func TestFileReadOutputCapAndMasking(t *testing.T) {
	f := newReadFixture(t)
	f.cfg.OutputBytes = 1024
	key := "AKIAABCDEFGHIJKLMNOP"
	// Place the key so it straddles the output cap.
	writeFile(t, filepath.Join(f.work, "big.log"), strings.Repeat("x", 950)+key+strings.Repeat("y", 5000))
	writeFile(t, filepath.Join(f.work, "small.env.txt"), "aws_key="+key+"\n")
	tool := newTool(t, NewFileRead, f.cfg)
	res, err := tool.Run(context.Background(), args(t, map[string]any{"path": "big.log"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Output) > 1024 || !res.Truncated {
		t.Errorf("len %d truncated %v, want <=1024 and truncated", len(res.Output), res.Truncated)
	}
	if strings.Contains(res.Output, key[:10]) {
		t.Errorf("partial secret survived the cap:\n%s", res.Output)
	}
	res, err = tool.Run(context.Background(), args(t, map[string]any{"path": "small.env.txt"}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Output, key) || res.Truncated {
		t.Errorf("unmasked or wrongly truncated: %+v", res)
	}
}

func TestFileReadBinary(t *testing.T) {
	f := newReadFixture(t)
	writeFile(t, filepath.Join(f.work, "blob.bin"), "ELF\x00\x01\x02binary")
	res, err := newTool(t, NewFileRead, f.cfg).Run(context.Background(), args(t, map[string]any{"path": "blob.bin"}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Output, "binary file") || strings.Contains(res.Output, "ELF") {
		t.Errorf("binary output %q", res.Output)
	}
}

func TestFileReadRefusals(t *testing.T) {
	f := newReadFixture(t)
	tool := newTool(t, NewFileRead, f.cfg)
	cases := map[string]string{
		"protected direct":  "~/.ssh/id_ed25519",
		"protected state":   "~/.cvkeharness/hmac.key",
		"dot-dot traversal": "../home/.ssh/id_ed25519",
	}
	want := map[string]error{"protected direct": safefs.ErrProtected, "protected state": safefs.ErrProtected, "dot-dot traversal": safefs.ErrProtected}
	if runtime.GOOS != "windows" {
		for name, target := range map[string]string{"final symlink": filepath.Join(f.home, ".ssh", "id_ed25519"), "dir symlink": filepath.Join(f.home, ".ssh"), "state symlink": filepath.Join(f.home, ".cvkeharness")} {
			if err := os.Symlink(target, filepath.Join(f.work, strings.ReplaceAll(name, " ", "-"))); err != nil {
				t.Fatal(err)
			}
		}
		cases["final symlink"] = "final-symlink"
		cases["dir symlink"] = "dir-symlink/id_ed25519"
		cases["state symlink"] = "state-symlink/hmac.key"
		cases["device"] = "/dev/null"
		for _, k := range []string{"final symlink", "dir symlink", "state symlink"} {
			want[k] = safefs.ErrProtected
		}
		want["device"] = safefs.ErrNotRegular
	}
	cases["directory"] = "."
	want["directory"] = safefs.ErrNotRegular
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := tool.Run(context.Background(), args(t, map[string]any{"path": p}))
			if !errors.Is(err, want[name]) {
				t.Fatalf("err = %v, want %v (output %q)", err, want[name], res.Output)
			}
			if strings.Contains(res.Output, "secret") || strings.Contains(res.Output, "STATE KEY") {
				t.Fatal("protected content in output")
			}
		})
	}
}

func newTool(t *testing.T, ctor func(ReadConfig) (Tool, error), cfg ReadConfig) Tool {
	t.Helper()
	tool, err := ctor(cfg)
	if err != nil {
		t.Fatalf("constructor: %v", err)
	}
	return tool
}

// TestTaintRuleIsConsistent checks every row of the shared taint rule
// (internal/shell/taint.go) and that all read paths agree on one file.
func TestTaintRuleIsConsistent(t *testing.T) {
	for path, want := range map[string]string{
		"/var/log/nginx/error.log":       "log",
		"/var/log/syslog":                "log",
		"/srv/app/worker.log":            "log",
		"/srv/app/worker.log.3":          "log",
		"/tmp/upload.txt":                "temp",
		"/var/tmp/x":                     "temp",
		"/dev/shm/x":                     "temp",
		filepath.Join(os.TempDir(), "x"): "temp",
		"/etc/nginx/nginx.conf":          "",
		"/srv/app/config.yaml":           "",
	} {
		if got := TaintForPath(path); got != want {
			t.Errorf("TaintForPath(%q) = %q, want %q", path, got, want)
		}
	}

	cfg := diagConfig(t, "linux")
	logFile := filepath.Join(cfg.LogDir, "syslog")
	readTool, err := NewFileRead(cfg)
	if err != nil {
		t.Fatal(err)
	}
	searchTool, err := NewFileSearch(cfg)
	if err != nil {
		t.Fatal(err)
	}
	logTool := newTool(t, NewLogInspect, cfg)
	for name, res := range map[string]Result{
		"log_inspect": run(t, logTool, `{"source":"file","path":"`+logFile+`","lines":2}`),
		"file_read":   run(t, readTool, `{"path":"`+logFile+`"}`),
		"file_search": run(t, searchTool, `{"root":"`+cfg.LogDir+`","pattern":"instructions"}`),
	} {
		if res.Taint == "" {
			t.Errorf("%s of a log file is not tainted", name)
		}
	}
	// An ordinary file outside the taint locations (this repository's own
	// fixture, read only) is not tainted, by file_read or file_search.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(wd, "testdata", "package_manage", "apt-empty.txt")
	if TaintForPath(fixture) != "" {
		t.Skipf("the repository checkout %s is under a taint location", wd)
	}
	plain := ReadConfig{Home: cfg.Home, WorkDir: wd, LogDir: cfg.LogDir}
	readPlain, err := NewFileRead(plain)
	if err != nil {
		t.Fatal(err)
	}
	searchPlain, err := NewFileSearch(plain)
	if err != nil {
		t.Fatal(err)
	}
	if res := run(t, readPlain, `{"path":"`+fixture+`"}`); res.Taint != "" {
		t.Errorf("file_read of an ordinary file tainted: %q", res.Taint)
	}
	if res := run(t, searchPlain, `{"root":"`+filepath.Dir(fixture)+`","pattern":"Reading"}`); res.Taint != "" {
		t.Errorf("file_search of ordinary files tainted: %q", res.Taint)
	}
}

// A symlink in the working directory that resolves to a credential file
// elsewhere is refused without naming the resolved file.
func TestProtectedRefusalNeverNamesTheResolvedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}
	f := newReadFixture(t)
	elsewhere := filepath.Join(filepath.Dir(f.work), "vault-7f3a")
	writeFile(t, filepath.Join(elsewhere, "deploy-prod.pem"), "-----BEGIN PRIVATE KEY-----\nx\n")
	if err := os.Symlink(filepath.Join(elsewhere, "deploy-prod.pem"), filepath.Join(f.work, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.home, ".ssh", "id_ed25519"), filepath.Join(f.work, "readme.txt")); err != nil {
		t.Fatal(err)
	}
	tool, err := NewFileRead(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"notes.txt": "credential", "readme.txt": "~/.ssh"} {
		_, err := tool.Run(context.Background(), args(t, map[string]any{"path": name}))
		if !errors.Is(err, ErrNotApprovable) || !errors.Is(err, safefs.ErrProtected) {
			t.Fatalf("%s: %v", name, err)
		}
		for _, leak := range []string{"vault-7f3a", "deploy-prod", "id_ed25519", f.home} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: refusal leaks %q: %v", name, leak, err)
			}
		}
		if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: refusal %q does not name the operand and the protected entry %q", name, err, want)
		}
	}
}

// Shell startup files and version-control internals are refused by the
// typed reads exactly as the shell classifier refuses reading them.
func TestStartupFilesAndVCSInternalsMatchTheShell(t *testing.T) {
	f := newReadFixture(t)
	for _, rel := range []string{".zshrc", ".bashrc", ".profile", ".zshenv"} {
		writeFile(t, filepath.Join(f.home, rel), "export TOKEN=x\n")
	}
	writeFile(t, filepath.Join(f.work, ".git", "config"), "[remote]\n")
	writeFile(t, filepath.Join(f.work, ".git", "hooks", "pre-commit"), "#!/bin/sh\n")
	writeFile(t, filepath.Join(f.work, "src", "main.go"), "package main // TOKEN\n")
	read, err := NewFileRead(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	search, err := NewFileSearch(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"~/.zshrc", "~/.bashrc", "~/.profile", "~/.zshenv", ".git/config", ".git/hooks/pre-commit"} {
		raw := args(t, map[string]any{"path": p})
		if err := read.(Prechecker).Precheck(raw); !errors.Is(err, ErrNotApprovable) {
			t.Errorf("file_read precheck %s = %v", p, err)
		}
		effects, err := read.Effects(raw)
		if err != nil || !slices.Contains(settings(effects), securitypolicy.SettingCredentialAccess) {
			t.Errorf("file_read effects %s = %v %v", p, effects, err)
		}
	}
	res := run(t, search, `{"root":"`+f.work+`","pattern":"TOKEN"}`)
	if strings.Contains(res.Output, ".git/") || !strings.Contains(res.Output, "src/main.go") {
		t.Errorf("file_search output:\n%s", res.Output)
	}
	res = run(t, search, `{"root":"`+f.home+`","pattern":"TOKEN"}`)
	if strings.Contains(res.Output, "zshrc") || strings.Contains(res.Output, "bashrc") {
		t.Errorf("file_search of home searched startup files:\n%s", res.Output)
	}
}
