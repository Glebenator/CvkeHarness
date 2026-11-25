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

// helperSpec is the plan Prepare sends over the pipe. Argv, env and paths
// are byte strings ([]byte, base64 in JSON): a JSON string would replace
// invalid UTF-8 with U+FFFD, changing argv after policy evaluation and
// making a grant for "sub-\x80" name a different directory.
type helperSpec struct {
	Argv   [][]byte    `json:"argv"`
	Env    [][]byte    `json:"env"`
	Grants []wireGrant `json:"grants"`
	Local  bool        `json:"local"`
	// MaxABI caps the ABI used (tests only; it never raises it).
	MaxABI int `json:"max_abi,omitempty"`
}

type wireGrant struct {
	Path   []byte `json:"path"`
	Access access `json:"access"`
}

// helperPlan is a decoded helperSpec.
type helperPlan struct {
	argv, env []string
	grants    []grant
	local     bool
	maxABI    int
}

func toBytes(ss []string) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = []byte(s)
	}
	return out
}

func toStrings(bs [][]byte) []string {
	if bs == nil {
		return nil
	}
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = string(b)
	}
	return out
}

func encodeHelperSpec(argv, env []string, grants []grant, local bool, maxABI int) ([]byte, error) {
	spec := helperSpec{Argv: toBytes(argv), Env: toBytes(env), Local: local, MaxABI: maxABI}
	for _, g := range grants {
		spec.Grants = append(spec.Grants, wireGrant{Path: []byte(g.Path), Access: g.Access})
	}
	return json.Marshal(spec)
}

func decodeHelperSpec(data []byte) (*helperPlan, error) {
	var spec helperSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("decode sandbox spec: %w", err)
	}
	plan := &helperPlan{argv: toStrings(spec.Argv), env: toStrings(spec.Env), local: spec.Local, maxABI: spec.MaxABI}
	for _, g := range spec.Grants {
		plan.grants = append(plan.grants, grant{Path: string(g.Path), Access: g.Access})
	}
	if len(plan.argv) == 0 || !filepath.IsAbs(plan.argv[0]) {
		return nil, errors.New("sandbox spec: argv[0] must be an absolute path")
	}
	if plan.env == nil {
		return nil, errors.New("sandbox spec: no environment")
	}
	return plan, nil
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
	if spec.maxABI > 0 && spec.maxABI < abi {
		abi = spec.maxABI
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
	if err := restrictSelf(abi, spec.grants, spec.local); err != nil {
		return err
	}
	if err := installSeccomp(abi, spec.local); err != nil {
		return err
	}
	if err := syscall.Exec(spec.argv[0], spec.argv, spec.env); err != nil {
		return fmt.Errorf("exec %s: %w", spec.argv[0], err)
	}
	return errors.New("exec returned")
}

// errNotPlanPipe is what a hand-run "cvkeharness __sandbox-exec" gets.
var errNotPlanPipe = errors.New(HelperArg + " is an internal command started by cvkeharness for Tier A sandboxing; it is not meant to be run by hand (fd 3 is not its plan pipe)")

func readSpec() (*helperPlan, error) {
	// Only a pipe is read: run by hand, fd 3 is whatever the shell left
	// there (a file, a socket, a terminal).
	var st unix.Stat_t
	if err := unix.Fstat(specFD, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return nil, errNotPlanPipe
	}
	f := os.NewFile(specFD, "sandbox-spec")
	if f == nil {
		return nil, errNotPlanPipe
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSpecBytes+1))
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("read sandbox spec: %w", err)
	}
	if len(data) > maxSpecBytes {
		return nil, errors.New("sandbox spec too large")
	}
	return decodeHelperSpec(data)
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

// dropCapabilities leaves the target at most CAP_DAC_OVERRIDE (euid 0) or
// no capabilities at all (anyone else). After execve root's capabilities
// would be its bounding set, but no_new_privs (already set) clamps the new
// permitted set to the helper's permitted set, so the capset below is what
// binds: Inheritable, Ambient and everything else in Permitted and
// Effective are cleared. A root Tier A command keeps the ability to read
// any file Landlock grants but loses everything that could step around
// Landlock: loading modules from TMPDIR (CAP_SYS_MODULE),
// open_by_handle_at (CAP_DAC_READ_SEARCH), raw I/O, ptrace, BPF, chown and
// so on.
//
// The bounding set is also emptied (except CAP_DAC_OVERRIDE for root) when
// CAP_SETPCAP is effective, as defence in depth; without CAP_SETPCAP
// (docker run --cap-drop=SETPCAP) PR_CAPBSET_DROP fails with EPERM and is
// skipped, which the clamp above makes harmless.
func dropCapabilities() error {
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil && err != unix.EINVAL {
		return fmt.Errorf("clear ambient capabilities: %w", err)
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	var keep uint32
	if unix.Geteuid() == 0 {
		keep = 1 << unix.CAP_DAC_OVERRIDE
	}
	if data[0].Effective&(1<<unix.CAP_SETPCAP) != 0 {
		if err := dropBoundingSet(keep); err != nil {
			return err
		}
	}
	data[0].Inheritable, data[1].Inheritable = 0, 0
	data[0].Permitted &= keep
	data[0].Effective &= keep
	data[1].Permitted, data[1].Effective = 0, 0
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capset: %w", err)
	}
	return nil
}

// dropBoundingSet removes every capability not in keep (a mask of the low
// 32 capabilities) from the bounding set. EPERM is ignored.
func dropBoundingSet(keep uint32) error {
	for c := 0; ; c++ {
		if c < 32 && keep&(1<<c) != 0 {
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
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil && err != unix.EPERM {
			return fmt.Errorf("drop capability %d: %w", c, err)
		}
	}
}
