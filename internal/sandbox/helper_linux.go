// Implements the Linux re-exec helper that applies Landlock and seccomp before execing.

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

const (
	specFD            = 3
	maxSpecBytes      = 16 << 20
	closeRangeCloexec = 1 << 2
)

type helperSpec struct {
	Argv   [][]byte    `json:"argv"`
	Env    [][]byte    `json:"env"`
	Grants []wireGrant `json:"grants"`
	Local  bool        `json:"local"`
	MaxABI int         `json:"max_abi,omitempty"`
}

type wireGrant struct {
	Path   []byte `json:"path"`
	Access access `json:"access"`
}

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

func HelperMain() {
	err := ExecHelper()
	fmt.Fprintln(os.Stderr, "cvkeharness sandbox:", err)
	os.Exit(HelperFailedExit)
}

func ExecHelper() error {
	runtime.LockOSThread()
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

var errNotPlanPipe = errors.New(HelperArg + " is an internal command started by cvkeharness for Tier A sandboxing; it is not meant to be run by hand (fd 3 is not its plan pipe)")

func readSpec() (*helperPlan, error) {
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

func dropBoundingSet(keep uint32) error {
	for c := 0; ; c++ {
		if c < 32 && keep&(1<<c) != 0 {
			continue
		}
		in, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0)
		if err == unix.EINVAL {
			return nil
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
