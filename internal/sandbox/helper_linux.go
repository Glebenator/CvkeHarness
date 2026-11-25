package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// The helper is the binary itself re-executed by Prepare as
// "/proc/self/exe __sandbox-exec". It reads the plan from the pipe on fd 3,
// confines its own thread and execve(2)s the target.
//
// Why this is sound in a multi-threaded Go process, with or without -race
// and with CGO_ENABLED=0: no_new_privs, the capability bounding set, the
// Landlock domain and a seccomp filter installed without TSYNC are all
// per-thread (task) state. runtime.LockOSThread pins this goroutine to one
// OS thread for the rest of the helper, so every prctl/landlock/seccomp call
// below lands on that same thread, and syscall.Exec issues execve(2) from
// it. execve in a multi-threaded process first kills every other thread
// (de_thread) and the calling thread's credentials, Landlock domain,
// no_new_privs flag and seccomp filter carry over into the new program,
// which therefore starts with exactly this thread's restrictions. The other
// Go runtime threads never become restricted, but they only run runtime
// code of this helper and are destroyed by execve. Nothing between
// restriction and exec runs code an attacker controls.

const (
	specFD       = 3
	maxSpecBytes = 16 << 20
	// CLOSE_RANGE_CLOEXEC (Linux 5.11, older than any Landlock kernel);
	// x/sys/unix does not export it.
	closeRangeCloexec = 1 << 2
)

// helperSpec is the plan Prepare sends over the pipe.
type helperSpec struct {
	Argv   []string `json:"argv"`
	Env    []string `json:"env"`
	Grants []grant  `json:"grants"`
	Local  bool     `json:"local"`
	// MaxABI caps the ABI used (tests only; it never raises it).
	MaxABI int `json:"max_abi,omitempty"`
}

// HelperMain runs ExecHelper and, if it returns, reports the error on stderr
// and exits with HelperFailedExit.
func HelperMain() {
	err := ExecHelper()
	fmt.Fprintln(os.Stderr, "cvkeharness sandbox:", err)
	os.Exit(HelperFailedExit)
}

// ExecHelper confines the calling thread according to the plan on fd 3 and
// execs the target. It only returns on failure; it never runs the target
// unconfined.
func ExecHelper() error {
	runtime.LockOSThread() // never unlocked: this thread execs or the process exits
	spec, err := readSpec()
	if err != nil {
		return err
	}
	if err := cloexecInheritedFDs(); err != nil {
		return err
	}
	abi, err := landlockABI()
	if err != nil {
		return err
	}
	if spec.MaxABI > 0 && spec.MaxABI < abi {
		abi = spec.MaxABI
	}
	// no_new_privs first: landlock_restrict_self and an unprivileged seccomp
	// filter require it, and it makes setuid/file-capability binaries (ping
	// on some distributions, sudo) run without their privileges.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("PR_SET_NO_NEW_PRIVS: %w", err)
	}
	if err := dropCapabilities(); err != nil {
		return err
	}
	if err := restrictSelf(abi, spec.Grants, spec.Local); err != nil {
		return err
	}
	if err := installSeccomp(abi, spec.Local); err != nil {
		return err
	}
	if err := syscall.Exec(spec.Argv[0], spec.Argv, spec.Env); err != nil {
		return fmt.Errorf("exec %s: %w", spec.Argv[0], err)
	}
	return errors.New("exec returned")
}

func readSpec() (*helperSpec, error) {
	f := os.NewFile(specFD, "sandbox-spec")
	if f == nil {
		return nil, errors.New("no sandbox spec on fd 3")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSpecBytes+1))
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("read sandbox spec: %w", err)
	}
	if len(data) > maxSpecBytes {
		return nil, errors.New("sandbox spec too large")
	}
	var spec helperSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("decode sandbox spec: %w", err)
	}
	if len(spec.Argv) == 0 || !filepath.IsAbs(spec.Argv[0]) {
		return nil, errors.New("sandbox spec: argv[0] must be an absolute path")
	}
	if spec.Env == nil {
		return nil, errors.New("sandbox spec: no environment")
	}
	return &spec, nil
}

// cloexecInheritedFDs makes every fd >= 3 close-on-exec, so nothing the
// parent leaked (a secret file, a socket, the harness's state DB) survives
// into the target. close_range(3, ~0, CLOSE_RANGE_CLOEXEC) is used instead
// of closing outright: the Go runtime of this helper may own fds >= 3 (the
// netpoller's epoll and eventfd, registered when fd 3 was opened
// non-blocking), and closing them under it can crash the helper or let a
// later open reuse the number. Marked fds close atomically at execve, which
// is the only point that matters. Without close_range (old seccomp
// profiles) /proc/self/fd is walked instead.
func cloexecInheritedFDs() error {
	if err := unix.CloseRange(3, ^uint(0), closeRangeCloexec); err == nil {
		return nil
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("enumerate fds: %w", err)
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd < 3 {
			continue
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil && err != unix.EBADF {
			return fmt.Errorf("fd %d: %w", fd, err)
		}
	}
	return nil
}

// dropCapabilities clears ambient and inheritable capabilities and, for
// root, empties the capability bounding set except CAP_DAC_OVERRIDE. After
// execve root's capabilities are its bounding set, so a root Tier A command
// keeps the ability to read any file Landlock grants but loses everything
// that could step around Landlock: loading modules from TMPDIR (CAP_SYS_MODULE),
// open_by_handle_at (CAP_DAC_READ_SEARCH), raw I/O, ptrace, BPF, chown and
// so on. Root fails closed if a capability cannot be dropped.
func dropCapabilities() error {
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil && err != unix.EINVAL {
		return fmt.Errorf("clear ambient capabilities: %w", err)
	}
	// Root's post-exec permitted set is bounding | inheritable, so the
	// inheritable set must be empty too.
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	data[0].Inheritable, data[1].Inheritable = 0, 0
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("clear inheritable capabilities: %w", err)
	}
	root := unix.Geteuid() == 0 || unix.Getuid() == 0
	for c := 0; ; c++ {
		if c == unix.CAP_DAC_OVERRIDE {
			continue
		}
		in, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0)
		if err == unix.EINVAL {
			return nil // past CAP_LAST_CAP
		}
		if err != nil {
			return fmt.Errorf("read capability %d: %w", c, err)
		}
		if in != 1 {
			continue
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil {
			if !root {
				return nil // an unprivileged user has no capabilities to lose
			}
			return fmt.Errorf("drop capability %d: %w", c, err)
		}
	}
}
