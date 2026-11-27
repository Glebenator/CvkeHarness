//go:build linux || darwin

package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/shell"
)

// TestTaintRuleIsConsistent checks every row of the shared taint rule
// (internal/shell/taint.go) and that all read paths agree on one file.
func TestTaintRuleIsConsistent(t *testing.T) {
	for path, want := range map[string]string{
		"/var/log/nginx/error.log": "log",
		"/var/log/syslog":          "log",
		"/srv/app/worker.log":      "log",
		"/srv/app/worker.log.3":    "log",
		"/tmp/upload.txt":          "temp",
		"/var/tmp/x":               "temp",
		"/dev/shm/x":               "temp",
		"/etc/nginx/nginx.conf":    "",
		"/srv/app/config.yaml":     "",
	} {
		if got := shell.PathTaint(path); got != want {
			t.Errorf("shell.PathTaint(%q) = %q, want %q", path, got, want)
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
	if shell.PathTaint(fixture) != "" {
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
	plain.UntrustedRoots = []string{filepath.Dir(fixture)}
	readUntrusted := newTool(t, NewFileRead, plain)
	searchUntrusted := newTool(t, NewFileSearch, plain)
	for _, res := range []Result{
		run(t, readUntrusted, `{"path":"`+fixture+`"}`),
		run(t, searchUntrusted, `{"root":"`+filepath.Dir(fixture)+`","pattern":"Reading"}`),
	} {
		if !strings.Contains(res.Taint, ":untrusted:") {
			t.Errorf("untrusted root result = %+v", res)
		}
	}

}
