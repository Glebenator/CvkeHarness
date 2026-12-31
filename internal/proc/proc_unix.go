//go:build unix

// Implements Unix process-group setup and killing, FD closing, trusted PATHs, and temp-dir checks.

package proc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

type platform struct{}

func hardenAttr(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	cmd.SysProcAttr.Setpgid = false
	cmd.SysProcAttr.Pgid = 0
	cmd.SysProcAttr.Setctty = false
	cmd.SysProcAttr.Foreground = false
}

func (platform) attach(*os.Process) error { return nil }

func (platform) release() {}

func (platform) kill(p *os.Process) error {
	if p == nil {
		return nil
	}
	return killGroup(p.Pid, syscall.SIGKILL)
}

func (platform) killExited(p *os.Process) error {
	if p == nil {
		return nil
	}
	return killExitedGroup(p.Pid)
}

const exitedGroupGrace = 50 * time.Millisecond

func killExitedGroup(pgid int) error {
	deadline := time.Now().Add(exitedGroupGrace)
	for {
		err := killGroup(pgid, syscall.SIGKILL)
		if err == nil || !errors.Is(err, syscall.EPERM) {
			return err
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(time.Millisecond)
	}
}

func killGroup(pgid int, sig syscall.Signal) error {
	if pgid <= 1 {
		return fmt.Errorf("proc: refusing to signal process group %d", pgid)
	}
	err := syscall.Kill(-pgid, sig)
	switch {
	case err == nil, errors.Is(err, syscall.ESRCH):
		return nil
	case errors.Is(err, syscall.EPERM) && groupOnlyExiting(pgid):
		return nil
	}
	return fmt.Errorf("proc: kill process group %d: %w", pgid, err)
}

func checkEnvPlatform([]string) error { return nil }

func exitSignal(ps *os.ProcessState) string {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return ws.Signal().String()
	}
	return ""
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

var (
	tempVars      = []string{"TMPDIR"}
	inheritVars   = []string{"LANG", "LC_ALL", "TERM", "TZ"}
	fixedNames    []string
	identityNames = []string{"HOME", "USER"}
)

func envKey(name string) string { return name }

const envNameExtra = ""

func fixedVars() ([][2]string, error) { return nil, nil }

func identityVars() [][2]string {
	u, err := user.Current()
	if err != nil {
		return nil
	}
	var out [][2]string
	if u.HomeDir != "" {
		out = append(out, [2]string{"HOME", u.HomeDir})
	}
	if u.Username != "" {
		out = append(out, [2]string{"USER", u.Username})
	}
	return out
}

func candidates(path string) []string { return []string{path} }

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

func systemOwned(real string) bool {
	fi, err := os.Lstat(real)
	if err != nil || !fi.Mode().IsRegular() || !rootOnly(fi) {
		return false
	}
	for dir := filepath.Dir(real); ; dir = filepath.Dir(dir) {
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() || !rootOnly(fi) {
			return false
		}
		if dir == filepath.Dir(dir) {
			return true
		}
	}
}

func rootOnly(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}

func ownerOnly(fi fs.FileInfo) bool {
	uid, ok := ownerUID(fi)
	return ok && (uid == 0 || uid == os.Getuid()) && fi.Mode().Perm()&0o022 == 0
}

func ownerUID(fi fs.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

func checkCallerTempDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("not a directory (symlinks are refused)")
	}
	if uid, ok := ownerUID(fi); !ok || uid != os.Getuid() {
		return fmt.Errorf("owned by uid %d, not %d", uid, os.Getuid())
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("mode %v, want 0700", fi.Mode())
	}
	return nil
}

func checkTempRoot(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("not a directory")
	}
	uid, ok := ownerUID(fi)
	if ok && fi.Mode()&fs.ModeSticky != 0 && (uid == 0 || uid == os.Getuid()) {
		return nil
	}
	if !ok || uid != os.Getuid() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("owned by uid %d with mode %v: must be owned by uid %d and not group/other-writable, or sticky",
			uid, fi.Mode(), os.Getuid())
	}
	return nil
}
