package tools

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

var readCtors = map[string]func(ReadConfig) (Tool, error){
	"file_read": NewFileRead, "file_search": NewFileSearch,
	"log_inspect": NewLogInspect, "service_inspect": NewServiceInspect,
}

// I1: without a valid home the home-relative deny entries (~/.ssh,
// ~/Library/Keychains, the harness state) silently vanish, so the typed
// read tools must refuse to exist rather than run with a partial list.
func TestReadToolsRequireHomeAndGuard(t *testing.T) {
	f := newReadFixture(t)
	noHome := protected.New("")
	bad := map[string]ReadConfig{
		"relative home":    {Home: "relative/home", WorkDir: f.work},
		"missing home":     {Home: filepath.Join(f.work, "does-not-exist"), WorkDir: f.work},
		"home is a file":   {Home: filepath.Join(f.work, "app.conf"), WorkDir: f.work},
		"set without home": {Home: f.home, WorkDir: f.work, Protected: &noHome},
	}
	for name, cfg := range bad {
		for tool, ctor := range readCtors {
			if got, err := ctor(cfg); err == nil {
				t.Errorf("%s: %s constructed (%v) without a valid home", name, tool, got)
			}
		}
	}
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	for tool, ctor := range readCtors {
		if _, err := ctor(ReadConfig{WorkDir: f.work}); err == nil {
			t.Errorf("%s constructed with home discovery failing", tool)
		}
	}
	// The zero tool value is not usable either.
	if _, err := (&fileReadTool{}).Run(context.Background(), json.RawMessage(`{"path":"/etc/hosts"}`)); err == nil {
		t.Error("unconstructed file_read ran")
	}
}

// I2: reads honour ctx; a cancelled call never starts reading.
func TestFileReadHonoursContext(t *testing.T) {
	f := newReadFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := newTool(t, NewFileRead, f.cfg).Run(ctx, args(t, map[string]any{"path": "app.conf"})); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = readWithContext(ctx, r, func(rd ctxReader) (int, error) {
		buf := make([]byte, 1)
		return rd.Read(buf) // blocks: nothing is ever written
	})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Errorf("err = %v after %s, want prompt deadline", err, time.Since(start))
	}
}

func pemBlock(lines int) (string, []string) {
	var body []string
	for i := 0; i < lines; i++ {
		raw := []byte(fmt.Sprintf("secret-key-material-%04d-padding-padding-padding", i))
		body = append(body, base64.StdEncoding.EncodeToString(raw)[:64])
	}
	return "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Join(body, "\n") + "\n-----END RSA PRIVATE KEY-----\n", body
}

func assertNoPayload(t *testing.T, out string, payload []string) {
	t.Helper()
	for _, line := range payload {
		if strings.Contains(out, line[:24]) {
			t.Fatalf("private key payload %q leaked:\n%s", line, out)
		}
	}
}

// I3: masking must see complete records before any cut.
func TestMaskingBeforeCuts(t *testing.T) {
	f := newReadFixture(t)
	key := "AKIAABCDEFGHIJKLMNOP"
	writeFile(t, filepath.Join(f.work, "long.txt"), strings.Repeat("x", 229)+" "+key+" tail\n")
	pem, payload := pemBlock(30)
	writeFile(t, filepath.Join(f.work, "key.txt"), "intro\n"+pem+"after the key\n")
	t.Run("search clips after masking", func(t *testing.T) {
		res := runSearch(t, f.cfg, map[string]any{"root": ".", "pattern": "xxxx", "glob": "long.txt"})
		if strings.Contains(res.Output, key[:8]) {
			t.Errorf("partial key survived the line clip:\n%s", res.Output)
		}
		if !strings.Contains(res.Output, "long.txt:1:") {
			t.Errorf("match missing:\n%s", res.Output)
		}
	})
	t.Run("search masks multi-line records", func(t *testing.T) {
		res := runSearch(t, f.cfg, map[string]any{"root": ".", "pattern": payload[3][:12], "glob": "key.txt"})
		assertNoPayload(t, res.Output, payload)
		res = runSearch(t, f.cfg, map[string]any{"root": ".", "pattern": "after the key", "glob": "key.txt"})
		if !strings.Contains(res.Output, fmt.Sprintf("key.txt:%d: after the key", len(payload)+4)) {
			t.Errorf("line numbers shifted by masking:\n%s", res.Output)
		}
	})
	t.Run("tail of a key block", func(t *testing.T) {
		res, err := newTool(t, NewFileRead, f.cfg).Run(context.Background(), args(t, map[string]any{"path": "key.txt", "tail_lines": 5}))
		if err != nil {
			t.Fatal(err)
		}
		assertNoPayload(t, res.Output, payload)
		if !strings.Contains(res.Output, "after the key") {
			t.Errorf("benign tail line missing:\n%s", res.Output)
		}
	})
	t.Run("range starting inside a key block", func(t *testing.T) {
		res, err := newTool(t, NewFileRead, f.cfg).Run(context.Background(), args(t, map[string]any{"path": "key.txt", "start_line": 10, "end_line": 40}))
		if err != nil {
			t.Fatal(err)
		}
		assertNoPayload(t, res.Output, payload)
		if !strings.Contains(res.Output, "after the key") {
			t.Errorf("benign line missing:\n%s", res.Output)
		}
	})
	t.Run("range starting beyond the masking context", func(t *testing.T) {
		big, bigPayload := pemBlock(600)
		writeFile(t, filepath.Join(f.work, "bigkey.txt"), big+"done\n")
		res, err := newTool(t, NewFileRead, f.cfg).Run(context.Background(), args(t, map[string]any{"path": "bigkey.txt", "start_line": 500}))
		if err != nil {
			t.Fatal(err)
		}
		assertNoPayload(t, res.Output, bigPayload)
		if !strings.Contains(res.Output, "withheld") || !strings.Contains(res.Output, "done") {
			t.Errorf("want a withheld marker and the benign line:\n%s", res.Output)
		}
	})
	t.Run("tail window starting inside a key block", func(t *testing.T) {
		// The window is the last tailScanBytes; the header lies before it.
		big, bigPayload := pemBlock(tailScanBytes/65 + 2000)
		writeFile(t, filepath.Join(f.work, "hugekey.txt"), strings.Repeat("filler line\n", 1000)+big+"done\n")
		res, err := newTool(t, NewFileRead, f.cfg).Run(context.Background(), args(t, map[string]any{"path": "hugekey.txt", "tail_lines": 5}))
		if err != nil {
			t.Fatal(err)
		}
		assertNoPayload(t, res.Output, bigPayload)
		if !strings.Contains(res.Output, "withheld") || !strings.Contains(res.Output, "done") {
			t.Errorf("want a withheld marker and the benign line:\n%s", res.Output)
		}
	})
}

// I4: one cap on the complete result, on every path.
func TestOutputCapCoversEveryPath(t *testing.T) {
	f := newReadFixture(t)
	f.cfg.OutputBytes = 512
	deep := f.work
	for i := 0; i < 3; i++ {
		deep = filepath.Join(deep, strings.Repeat(string(rune('a'+i)), 200))
	}
	writeFile(t, filepath.Join(deep, "note.txt"), strings.Repeat("hello\n", 200))
	writeFile(t, filepath.Join(deep, "blob.bin"), "\x00\x01binary")
	tool := newTool(t, NewFileRead, f.cfg)
	for _, name := range []string{"note.txt", "blob.bin"} {
		res, err := tool.Run(context.Background(), args(t, map[string]any{"path": filepath.Join(deep, name)}))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Output) > 512 {
			t.Errorf("%s: output %d bytes > 512:\n%s", name, len(res.Output), res.Output)
		}
	}
	res := runSearch(t, f.cfg, map[string]any{"root": deep, "pattern": "hello"})
	if len(res.Output) > 512 {
		t.Errorf("search output %d bytes > 512", len(res.Output))
	}
}

func TestFileSearchEntryBudget(t *testing.T) {
	f := newReadFixture(t)
	old := searchMaxEntries
	searchMaxEntries = 50
	defer func() { searchMaxEntries = old }()
	for i := 0; i < 40; i++ {
		dir := filepath.Join(f.work, fmt.Sprintf("d%02d", i))
		for j := 0; j < 5; j++ {
			writeFile(t, filepath.Join(dir, fmt.Sprintf("f%d.txt", j)), "x\n")
		}
	}
	// No file matches the glob: before the budget, nothing was charged.
	res := runSearch(t, f.cfg, map[string]any{"root": ".", "pattern": "x", "glob": "*.none"})
	if !strings.Contains(res.Output, "stopped early: visited 50 entries") {
		t.Errorf("entry budget not enforced:\n%s", res.Output)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	res2, err := newTool(t, NewFileSearch, f.cfg).Run(ctx, args(t, map[string]any{"root": ".", "pattern": "x"}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res2.Output, "time budget") {
		t.Errorf("expired deadline not reported as the time budget:\n%s", res2.Output)
	}
}

// M1: ".." after a symlink is resolved against the real directory, as the
// OS would, not lexically.
func TestDotDotAfterSymlinkFollowsOS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	f := newReadFixture(t)
	writeFile(t, filepath.Join(f.work, "a", "b", "keep"), "")
	writeFile(t, filepath.Join(f.work, "a", "x.txt"), "INNER\n")
	writeFile(t, filepath.Join(f.work, "x.txt"), "OUTER\n")
	if err := os.Symlink(filepath.Join(f.work, "a", "b"), filepath.Join(f.work, "link")); err != nil {
		t.Fatal(err)
	}
	osView, err := os.ReadFile(filepath.Join(f.work, "link") + "/../x.txt")
	if err != nil {
		t.Fatal(err)
	}
	res, err := newTool(t, NewFileRead, f.cfg).Run(context.Background(), args(t, map[string]any{"path": "link/../x.txt"}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Output, strings.TrimSpace(string(osView))) {
		t.Errorf("tool read %q, OS reads %q", res.Output, osView)
	}
}

// M2: search output must not reveal whether a directory holds protected
// entries.
func TestFileSearchHidesProtectedEntries(t *testing.T) {
	f := newReadFixture(t)
	empty := filepath.Join(f.work, "empty")
	guarded := filepath.Join(f.work, "guarded")
	os.MkdirAll(empty, 0o700)
	writeFile(t, filepath.Join(guarded, ".env"), "x=1\n")
	writeFile(t, filepath.Join(guarded, "tls.key"), "x\n")
	a := runSearch(t, f.cfg, map[string]any{"root": empty, "pattern": "x"})
	b := runSearch(t, f.cfg, map[string]any{"root": guarded, "pattern": "x"})
	_, bodyA, _ := strings.Cut(a.Output, "\n")
	_, bodyB, _ := strings.Cut(b.Output, "\n")
	if bodyA != bodyB {
		t.Errorf("protected entries observable:\nempty:\n%s\nguarded:\n%s", a.Output, b.Output)
	}
}

// M3: a lexically protected target is refused before any approval card.
func TestPrecheckRefusesBeforeApproval(t *testing.T) {
	f := newReadFixture(t)
	cases := []struct {
		ctor func(ReadConfig) (Tool, error)
		bad  string
		good string
	}{
		{NewFileRead, `{"path":"~/.ssh/id_ed25519"}`, `{"path":"app.conf"}`},
		{NewFileSearch, `{"root":"~/.cvkeharness","pattern":"x"}`, `{"root":".","pattern":"x"}`},
		{NewLogInspect, `{"source":"file","path":"/var/log/app/.env"}`, `{"source":"file","path":"/var/log/syslog"}`},
	}
	for _, tc := range cases {
		tool := newTool(t, tc.ctor, f.cfg)
		pc, ok := tool.(Prechecker)
		if !ok {
			t.Fatalf("%s does not implement Prechecker", tool.Name())
		}
		err := pc.Precheck(json.RawMessage(tc.bad))
		if !errors.Is(err, ErrNotApprovable) {
			t.Errorf("%s Precheck(%s) = %v, want ErrNotApprovable", tool.Name(), tc.bad, err)
		}
		effects, eerr := tool.Effects(json.RawMessage(tc.bad))
		if eerr != nil || len(effects) < 2 || effects[len(effects)-1].Setting != securitypolicy.SettingCredentialAccess {
			t.Errorf("%s Effects(%s) = %v, %v; credential access must still be declared", tool.Name(), tc.bad, effects, eerr)
		}
		if _, err := tool.Run(context.Background(), json.RawMessage(tc.bad)); !errors.Is(err, ErrNotApprovable) {
			t.Errorf("%s Run(%s) = %v, want ErrNotApprovable", tool.Name(), tc.bad, err)
		}
		if err := pc.Precheck(json.RawMessage(tc.good)); err != nil {
			t.Errorf("%s Precheck(%s) = %v", tool.Name(), tc.good, err)
		}
	}
}
