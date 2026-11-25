package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

func runSearch(t *testing.T, cfg ReadConfig, a map[string]any) Result {
	t.Helper()
	res, err := newTool(t, NewFileSearch, cfg).Run(context.Background(), args(t, a))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestFileSearchMatches(t *testing.T) {
	f := newReadFixture(t)
	writeFile(t, filepath.Join(f.work, "sub", "nginx.conf"), "server {\n  listen 443 ssl;\n}\n")
	writeFile(t, filepath.Join(f.work, "sub", "notes.md"), "Listen carefully\n")
	cases := []struct {
		name        string
		args        map[string]any
		has, hasNot []string
	}{
		{"literal", map[string]any{"root": ".", "pattern": "listen"}, []string{"app.conf:1: listen 80", "sub/nginx.conf:2:   listen 443 ssl;", "2 matches in 3 files"}, []string{"Listen carefully"}},
		{"case insensitive", map[string]any{"root": ".", "pattern": "LISTEN", "case_insensitive": true}, []string{"sub/notes.md:1: Listen carefully", "3 matches"}, nil},
		{"regex", map[string]any{"root": ".", "pattern": `listen \d{3}\b`, "regex": true}, []string{"sub/nginx.conf:2:"}, []string{"app.conf"}},
		{"literal metachars", map[string]any{"root": ".", "pattern": "listen 4.3"}, []string{"0 matches"}, nil},
		{"glob", map[string]any{"root": ".", "pattern": "listen", "glob": "*.conf", "case_insensitive": true}, []string{"app.conf:1:", "sub/nginx.conf:2:"}, []string{"notes.md"}},
		{"max depth 0", map[string]any{"root": ".", "pattern": "listen", "max_depth": 0}, []string{"app.conf:1:", "1 paths skipped (below max_depth)"}, []string{"nginx.conf"}},
		{"max matches", map[string]any{"root": ".", "pattern": "listen", "max_matches": 1}, []string{"1 matches", "stopped early: reached max_matches 1"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runSearch(t, f.cfg, tc.args)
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
		})
	}
}

func TestFileSearchSkipsProtectedSilently(t *testing.T) {
	f := newReadFixture(t)
	writeFile(t, filepath.Join(f.home, "projects", "readme.txt"), "secret sauce recipe\n")
	writeFile(t, filepath.Join(f.home, "projects", ".env"), "secret=hunter2\n")
	writeFile(t, filepath.Join(f.home, "projects", "tls.key"), "secret key\n")
	res := runSearch(t, f.cfg, map[string]any{"root": "~", "pattern": "secret", "case_insensitive": true})
	if !strings.Contains(res.Output, "projects/readme.txt:1:") {
		t.Errorf("ordinary match missing:\n%s", res.Output)
	}
	// ~/.ssh, ~/.cvkeharness, .env and *.key are all skipped by name, and
	// silently: a count would reveal which directories hold credentials.
	if strings.Contains(res.Output, "(protected)") || !strings.Contains(res.Output, protectedNote) {
		t.Errorf("protected entries counted, or the fixed note missing:\n%s", res.Output)
	}
	for _, leak := range []string{"PRIVATE KEY", "hunter2", "secret key", ".ssh/", ".cvkeharness/"} {
		if strings.Contains(res.Output, leak) {
			t.Errorf("protected content %q in output:\n%s", leak, res.Output)
		}
	}
}

func TestFileSearchNeverFollowsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	f := newReadFixture(t)
	outside := filepath.Join(filepath.Dir(f.work), "outside")
	writeFile(t, filepath.Join(outside, "x.txt"), "listen outside\n")
	for name, target := range map[string]string{
		"to-ssh":     filepath.Join(f.home, ".ssh"),
		"to-key":     filepath.Join(f.home, ".ssh", "id_ed25519"),
		"to-outside": outside,
		"to-file":    filepath.Join(f.work, "app.conf"),
	} {
		if err := os.Symlink(target, filepath.Join(f.work, name)); err != nil {
			t.Fatal(err)
		}
	}
	res := runSearch(t, f.cfg, map[string]any{"root": ".", "pattern": "e"})
	if !strings.Contains(res.Output, "4 paths skipped (symlink)") {
		t.Errorf("symlink skip count missing:\n%s", res.Output)
	}
	for _, leak := range []string{"listen outside", "PRIVATE", "to-file:", "to-ssh/"} {
		if strings.Contains(res.Output, leak) {
			t.Errorf("followed a symlink (%q):\n%s", leak, res.Output)
		}
	}
}

func TestFileSearchCaps(t *testing.T) {
	f := newReadFixture(t)
	writeFile(t, filepath.Join(f.work, "huge.log"), strings.Repeat("listen\n", (searchMaxFileBytes/7)+10))
	writeFile(t, filepath.Join(f.work, "blob.bin"), "listen\x00\x00")
	res := runSearch(t, f.cfg, map[string]any{"root": ".", "pattern": "listen"})
	for _, s := range []string{"1 paths skipped (larger than 1 MiB)", "1 paths skipped (binary)"} {
		if !strings.Contains(res.Output, s) {
			t.Errorf("output lacks %q:\n%s", s, res.Output)
		}
	}
	// Output cap: many matching lines in one file.
	var b strings.Builder
	for i := 0; i < 900; i++ {
		fmt.Fprintf(&b, "listen line %d with some padding to make it longer\n", i)
	}
	writeFile(t, filepath.Join(f.work, "many.txt"), b.String())
	f.cfg.OutputBytes = 1024
	res = runSearch(t, f.cfg, map[string]any{"root": ".", "pattern": "listen", "max_matches": 1000})
	if len(res.Output) > 1024 || !res.Truncated {
		t.Errorf("len %d truncated %v, want <=1024 and truncated", len(res.Output), res.Truncated)
	}
}

func TestFileSearchRootRefusals(t *testing.T) {
	f := newReadFixture(t)
	tool := newTool(t, NewFileSearch, f.cfg)
	effects, err := tool.Effects(json.RawMessage(`{"root":"~/.ssh","pattern":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := settings(effects); len(got) != 2 || got[1] != securitypolicy.SettingCredentialAccess {
		t.Errorf("effects %v, want credential access", got)
	}
	if _, err := tool.Run(context.Background(), json.RawMessage(`{"root":"~/.ssh","pattern":"x"}`)); !errors.Is(err, safefs.ErrProtected) {
		t.Errorf("Run(~/.ssh) err = %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(f.home, ".cvkeharness"), filepath.Join(f.work, "state")); err != nil {
			t.Fatal(err)
		}
		if _, err := tool.Run(context.Background(), json.RawMessage(`{"root":"state","pattern":"x"}`)); !errors.Is(err, safefs.ErrProtected) {
			t.Errorf("Run(symlink to state) err = %v", err)
		}
	}
	for _, raw := range []string{
		`{"root":".","pattern":""}`,
		`{"root":".","pattern":"(","regex":true}`,
		`{"root":".","pattern":"x","glob":"[" }`,
		`{"root":".","pattern":"x","glob":"a/b"}`,
		`{"root":".","pattern":"x","max_depth":17}`,
		`{"root":".","pattern":"x","max_matches":5000}`,
		`{"root":".","pattern":"x","follow_symlinks":true}`,
		`{"pattern":"x"}`,
	} {
		if _, err := tool.Effects(json.RawMessage(raw)); err == nil {
			t.Errorf("Effects(%s) succeeded", raw)
		}
	}
}
