//go:build unix

package proc

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// platform needs no state on Unix: the group id is the child's pid.
type platform struct{}

func hardenAttr(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	// Setsid alone: adding Setpgid makes the child a group leader first and
	// setsid(2) then fails with EPERM. Setctty would need a TTY we never give.
	cmd.SysProcAttr.Setsid = true
	cmd.SysProcAttr.Setpgid = false
	cmd.SysProcAttr.Pgid = 0
	cmd.SysProcAttr.Setctty = false
	cmd.SysProcAttr.Foreground = false
}

func (platform) attach(*os.Process) error { return nil }

func (platform) release() {}

// kill signals the child's whole group. ESRCH (already gone) is ignored.
func (platform) kill(p *os.Process) {
	if p == nil || p.Pid <= 0 {
		return
	}
	_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
}

var (
	unixSystemPath = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"}
	darwinPath     = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin", "/opt/homebrew/sbin"}
)

func trustedPath() []string {
	if runtime.GOOS == "darwin" {
		return darwinPath
	}
	return unixSystemPath
}

// tempVars receive the private temp dir; inheritVars are copied from the
// parent when set.
var (
	tempVars    = []string{"TMPDIR"}
	inheritVars = []string{"HOME", "USER", "LANG", "LC_ALL", "TERM", "TZ"}
)

func envKey(name string) string { return name }

func candidates(path string) []string { return []string{path} }

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}
