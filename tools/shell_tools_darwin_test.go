//go:build darwin

// Runs the real Python, uv, npm and Go tools through the shell tool in the macOS project sandbox, without the network.

package tools

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func realProjectShell(t *testing.T) (run func(command, want string), dir string) {
	t.Helper()
	if st := sandbox.Default().Status(); !st.Available {
		t.Fatalf("platform sandbox unavailable: %s", st.Reason)
	}
	s := sp.DefaultSelection()
	if err := s.ApplyProfile(sp.ProfileAuto); err != nil {
		t.Fatal(err)
	}
	p, err := sp.Resolve(s)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, temp := filepath.Join(root, "home"), filepath.Join(root, "tmp")
	dir = filepath.Join(home, "project")
	for _, folder := range []string{dir, temp} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", temp)
	projectGit(t, dir, "init", "-q")
	writeFile(t, filepath.Join(dir, ".gitignore"), ".venv*/\n")
	tool, err := NewShellTool(ShellConfig{
		Mode: config.SandboxRequired, Home: home, WorkDir: dir, Authority: testAuthority(t, p), Principal: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := tool.Close(); err != nil {
			t.Error(err)
		}
		if left, _ := filepath.Glob(filepath.Join(temp, "cvkeharness-*")); len(left) != 0 {
			t.Errorf("folders left behind: %v", left)
		}
	})
	return func(command, want string) {
		t.Helper()
		args := shellCall(t, command, "")
		if review, err := tool.Preflight(args); err != nil || review.NeedsApproval || review.Sandbox != "project sandbox" {
			t.Fatalf("%q: %v, route %s (%s), %s", command, err, review.Route, review.RouteReason, review.Sandbox)
		}
		if res, err := tool.Run(t.Context(), args); err != nil || res.Failed || !strings.Contains(res.Output, want) {
			t.Fatalf("%q: %v, %s", command, err, res.Output)
		}
	}, dir
}

func requireTool(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skip(err)
	}
}

func TestProjectPythonEnvironments(t *testing.T) {
	const trust = `-c "import ssl; from pip._vendor import certifi; ssl.create_default_context(cafile=certifi.where()); print('trusted')"`
	for _, python := range []string{"/usr/bin/python3", "/opt/homebrew/bin/python3", "/usr/local/bin/python3"} {
		t.Run(python, func(t *testing.T) {
			requireTool(t, python)
			run, dir := realProjectShell(t)
			run(python+" -m venv .venv", "")
			run(".venv/bin/python "+trust, "trusted")
			run("rm -rf .venv", "")
			if _, err := os.Lstat(filepath.Join(dir, ".venv")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf(".venv is still there: %v", err)
			}
		})
	}
}

func TestProjectUV(t *testing.T) {
	requireTool(t, "uv")
	requireTool(t, "python3")
	run, dir := realProjectShell(t)
	writeFile(t, filepath.Join(dir, "pyproject.toml"), "[project]\nname = \"app\"\nversion = \"0.1.0\"\nrequires-python = \">=3.8\"\n")
	run("uv sync --offline", "")
	run("uv run --offline python -c 'print(6 * 7)'", "42")
	run("rm -rf .venv", "")
}

func TestProjectNPMTest(t *testing.T) {
	requireTool(t, "npm")
	run, dir := realProjectShell(t)
	writeFile(t, filepath.Join(dir, "package.json"), `{"name":"app","version":"1.0.0","scripts":{"test":"node test.js"}}`)
	writeFile(t, filepath.Join(dir, "test.js"), `require("assert").equal(process.env.npm_config_fetch_retries, "0"); console.log("passed")`)
	run("npm test", "passed")
}

func TestProjectGoTest(t *testing.T) {
	requireTool(t, "go")
	run, dir := realProjectShell(t)
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.test/app\n\ngo 1.21\n")
	writeFile(t, filepath.Join(dir, "app_test.go"), "package app\n\nimport \"testing\"\n\nfunc TestTemp(t *testing.T) { t.TempDir() }\n")
	run("go test ./...", "ok")
}

func TestProjectLoopbackTransfer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte(r.Method + " got " + string(body)))
	}))
	defer srv.Close()
	run, _ := realProjectShell(t)
	run("curl -sS -d hello "+srv.URL+"/echo", "POST got hello")
	run("curl -sS -o reply.txt "+srv.URL+" && cat reply.txt", "GET got")
}
