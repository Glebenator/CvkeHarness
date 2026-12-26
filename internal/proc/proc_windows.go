//go:build windows

// Implements Windows Job Object process-tree cleanup, environment defaults, and temp-dir checks.

package proc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type platform struct {
	job windows.Handle
	h   windows.Handle
}

var procNtResumeProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")

func hardenAttr(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_SUSPENDED
}

func (pl *platform) attach(p *os.Process) (err error) {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|
		windows.PROCESS_SUSPEND_RESUME|windows.SYNCHRONIZE, false, uint32(p.Pid))
	if err != nil {
		return fmt.Errorf("proc: OpenProcess: %w", err)
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		_ = windows.TerminateProcess(h, 1)
		_ = windows.CloseHandle(h)
		return fmt.Errorf("proc: CreateJobObject: %w", err)
	}
	fail := func(err error) error {
		_ = windows.TerminateProcess(h, 1)
		_ = windows.CloseHandle(job)
		_ = windows.CloseHandle(h)
		return err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return fail(fmt.Errorf("proc: SetInformationJobObject: %w", err))
	}
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		return fail(fmt.Errorf("proc: AssignProcessToJobObject: %w", err))
	}
	if err := procNtResumeProcess.Find(); err != nil {
		return fail(fmt.Errorf("proc: NtResumeProcess: %w", err))
	}
	if st, _, _ := procNtResumeProcess.Call(uintptr(h)); st != 0 {
		return fail(fmt.Errorf("proc: NtResumeProcess: %w", windows.NTStatus(st)))
	}
	pl.job, pl.h = job, h
	return nil
}

func (pl *platform) waitExit(*os.Process) bool {
	if pl.h == 0 {
		return false
	}
	ev, err := windows.WaitForSingleObject(pl.h, windows.INFINITE)
	return err == nil && ev == windows.WAIT_OBJECT_0
}

func (pl *platform) release() {
	if pl.job != 0 {
		_ = windows.CloseHandle(pl.job)
		pl.job = 0
	}
	if pl.h != 0 {
		_ = windows.CloseHandle(pl.h)
		pl.h = 0
	}
}

func exitSignal(*os.ProcessState) string { return "" }

func (pl *platform) killExited(p *os.Process) error { return pl.kill(p) }

func (pl *platform) kill(p *os.Process) error {
	if pl.job != 0 {
		if err := windows.TerminateJobObject(pl.job, 1); err != nil {
			return fmt.Errorf("proc: TerminateJobObject: %w", err)
		}
		return nil
	}
	if p != nil {
		if err := p.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return err
		}
	}
	return nil
}

func checkEnvPlatform(env []string) error {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, "SYSTEMROOT") && v != "" {
			return nil
		}
	}
	return fmt.Errorf("%w: SYSTEMROOT must be set", ErrNoEnv)
}

func trustedPath() []string {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		sys = `C:\Windows\System32`
	}
	win, err := windows.GetSystemWindowsDirectory()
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
		"SystemDrive", "PATHEXT", "USERDOMAIN", "HOMEDRIVE", "HOMEPATH",
		"APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)",
		"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS",
		"LANG", "LC_ALL", "TERM", "TZ",
	}
	fixedNames    = []string{"SystemRoot", "windir", "ComSpec"}
	identityNames = []string{"USERPROFILE", "USERNAME"}
)

func envKey(name string) string { return strings.ToUpper(name) }

const envNameExtra = "()"

func fixedVars() ([][2]string, error) {
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return nil, fmt.Errorf("proc: GetSystemWindowsDirectory: %w", err)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, fmt.Errorf("proc: GetSystemDirectory: %w", err)
	}
	return [][2]string{
		{"SystemRoot", win},
		{"windir", win},
		{"ComSpec", filepath.Join(sys, "cmd.exe")},
	}, nil
}

func identityVars() [][2]string {
	u, err := user.Current()
	if err != nil {
		return nil
	}
	var out [][2]string
	if u.HomeDir != "" {
		out = append(out, [2]string{"USERPROFILE", u.HomeDir})
	}
	if name := u.Username[strings.LastIndexByte(u.Username, '\\')+1:]; name != "" {
		out = append(out, [2]string{"USERNAME", name})
	}
	return out
}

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

func systemOwned(string) bool { return false }

func ownerOnly(fs.FileInfo) bool { return false }

func checkCallerTempDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return errors.New("not a plain directory (reparse points are refused)")
	}
	return nil
}

func checkTempRoot(dir string) error { return checkCallerTempDir(dir) }
