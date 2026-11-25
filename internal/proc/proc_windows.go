//go:build windows

package proc

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// platform holds the Job Object that owns the child and its descendants.
// Access is serialized by Process.mu.
type platform struct {
	job windows.Handle
}

func hardenAttr(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NEW_PROCESS_GROUP
}

// attach puts the started child in a fresh KILL_ON_JOB_CLOSE job, so
// terminating or closing the job ends every descendant created after this.
func (pl *platform) attach(p *os.Process) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("proc: CreateJobObject: %w", err)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("proc: SetInformationJobObject: %w", err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(p.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("proc: OpenProcess: %w", err)
	}
	defer windows.CloseHandle(h)
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("proc: AssignProcessToJobObject: %w", err)
	}
	pl.job = job
	return nil
}

func (pl *platform) release() {
	if pl.job != 0 {
		_ = windows.CloseHandle(pl.job) // KILL_ON_JOB_CLOSE ends stragglers
		pl.job = 0
	}
}

func (pl *platform) kill(p *os.Process) {
	if pl.job != 0 {
		_ = windows.TerminateJobObject(pl.job, 1)
		return
	}
	if p != nil {
		_ = p.Kill()
	}
}

func trustedPath() []string {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		sys = `C:\Windows\System32`
	}
	win, err := windows.GetWindowsDirectory()
	if err != nil {
		win = `C:\Windows`
	}
	return []string{
		sys,
		win,
		filepath.Join(sys, "Wbem"),
		filepath.Join(sys, "WindowsPowerShell", "v1.0"),
		filepath.Join(sys, "OpenSSH"),
	}
}

var (
	tempVars    = []string{"TEMP", "TMP"}
	inheritVars = []string{
		"SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT",
		"USERPROFILE", "USERNAME", "USERDOMAIN", "HOMEDRIVE", "HOMEPATH",
		"APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)",
		"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS",
		"LANG", "LC_ALL", "TERM", "TZ",
	}
)

// Windows variable names are case-insensitive.
func envKey(name string) string { return strings.ToUpper(name) }

// candidates tries the name as given and with .exe/.com; .bat/.cmd are
// excluded because they run through cmd.exe.
func candidates(path string) []string {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".exe" || ext == ".com" {
		return []string{path}
	}
	return []string{path + ".exe", path + ".com"}
}

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}
