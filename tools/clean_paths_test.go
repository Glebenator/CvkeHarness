// Tests that tool constructors clean the home and working directories they are given.

package tools

import (
	"os"
	"path/filepath"
	"testing"
)

func TestToolsCleanPassedInHomeAndWorkDir(t *testing.T) {
	home := t.TempDir()
	if real, err := filepath.EvalSymlinks(home); err == nil {
		home = real
	}
	if err := os.Mkdir(filepath.Join(home, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	dirty := home + "/./sub/.."
	env, err := newReadEnv(ReadConfig{Home: dirty, WorkDir: dirty + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if env.home != home || env.workDir != home {
		t.Fatalf("read env home %q work %q, want %q", env.home, env.workDir, home)
	}
	if _, err := newReadEnv(ReadConfig{Home: home, WorkDir: "relative/dir"}); err == nil {
		t.Fatal("a relative working directory was accepted")
	}
	tool, err := NewSystemCronManage(SystemCronConfig{Authority: newFakeCronAuthority(t, "reasonable"), Home: dirty, WorkDir: dirty + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if opts := tool.(*systemCronTool).shellOpts; opts.Home != home || opts.Dir != home {
		t.Fatalf("cron shell options home %q dir %q, want %q", opts.Home, opts.Dir, home)
	}
}
