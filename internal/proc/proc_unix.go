//go:build unix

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

// kill sends SIGKILL to the child's whole group. ESRCH (every member
// already gone) is success; any other failure is returned.
func (platform) kill(p *os.Process) error {
	if p == nil {
		return nil
	}
	return killGroup(p.Pid, syscall.SIGKILL)
}

// killExited kills the group of a leader whose exit has already been
// observed. A member may still be exiting then: XNU's killpg skips
// processes that are past exit1 but not yet zombies and returns EPERM when
// it signalled nobody. EPERM is re-checked briefly and then accepted: what
// is left is exiting or runs under an identity the harness may not signal
// (see "Kill contract"), and neither makes the finished stage a failure.
func (platform) killExited(p *os.Process) error {
	if p == nil {
		return nil
	}
	return killExitedGroup(p.Pid)
}

// exitedGroupGrace bounds how long killExitedGroup re-checks a group that
// answers EPERM after its leader exited.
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
		// kill(-1) would signal every process we may signal; kill(0) our
		// own group. Neither is ever a child's group.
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

// tempVars receive the private temp dir; inheritVars are copied from the
// parent when set. HOME and USER come from the launch identity instead.
var (
	tempVars    = []string{"TMPDIR"}
	inheritVars = []string{"LANG", "LC_ALL", "TERM", "TZ"}
	// fixedNames are set by the harness on every platform-specific path
	// (none on Unix beyond PATH, temp and identity vars).
	fixedNames    []string
	identityNames = []string{"HOME", "USER"}
)

// Unix variable names are case-sensitive.
func envKey(name string) string { return name }

const envNameExtra = ""

func fixedVars() ([][2]string, error) { return nil, nil }

// identityVars describes the user the child runs as (the harness's own
// uid), from the user database rather than the parent environment.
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

// systemOwned reports whether real (a symlink-free absolute path) and every
// directory above it are owned by root and writable by nobody else.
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

func ownerUID(fi fs.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// checkCallerTempDir requires a caller-supplied TMPDIR to be a real
// directory (not a symlink), owned by the current uid, mode 0700.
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

// checkTempRoot requires the parent of a created TMPDIR to be a directory
// that nobody else can rename entries in: owned by the current uid and not
// group/other-writable, or sticky and owned by root or us (like /tmp).
func checkTempRoot(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("not a directory")
	}
	uid, ok := ownerUID(fi)
	// A sticky directory stops other users renaming our entry, but not its
	// owner, so the owner must be root or us.
	if ok && fi.Mode()&fs.ModeSticky != 0 && (uid == 0 || uid == os.Getuid()) {
		return nil
	}
	if !ok || uid != os.Getuid() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("owned by uid %d with mode %v: must be owned by uid %d and not group/other-writable, or sticky",
			uid, fi.Mode(), os.Getuid())
	}
	return nil
}
