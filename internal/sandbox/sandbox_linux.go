// Implements Linux Landlock status probing, grant planning, and re-exec Tier A preparation.

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

var (
	execRoots = []string{"/usr", "/bin", "/sbin", "/lib", "/lib64"}
	readRoots = []string{"/etc", "/var/log", "/run/systemd/resolve", "/proc", "/sys", "/opt", "/srv"}
	devices   = []grant{
		{Path: "/dev/null", Access: accRead | accDev},
		{Path: "/dev/tty", Access: accRead | accDev},
		{Path: "/dev/zero", Access: accRead},
		{Path: "/dev/urandom", Access: accRead},
	}
	sandboxDeny = []string{"/dev", "/etc/ssl/private", "/etc/pki/tls/private"}
	rootSysDeny = []string{"/sys/kernel/security", "/sys/kernel/debug", "/sys/kernel/tracing",
		"/sys/firmware", "/sys/fs/pstore"}
)

const selfExe = "/proc/self/exe"

var testMaxABI int

type platformRunner struct{}

var probeStatus = sync.OnceValue(func() Status {
	abi, err := landlockABI()
	if err == nil {
		if _, statErr := os.Stat(selfExe); statErr != nil {
			err = fmt.Errorf("cannot re-exec helper: %w", statErr)
		}
	}
	if err != nil {
		return Status{Mechanism: "none", Reason: err.Error()}
	}
	return Status{Available: true, Mechanism: "landlock", Version: strconv.Itoa(abi), Warnings: statusWarnings(abi)}
})

func (platformRunner) Status() Status {
	st := probeStatus()
	st.Warnings = slices.Clone(st.Warnings)
	return st
}

func statusWarnings(abi int) []string {
	var w []string
	if socketReachable() {
		if nativeArch != nil {
			w = append(w, "docker group ⇒ Tier A socket unconfined: Landlock below ABI 9 cannot mediate connect() on pathname Unix sockets; only Spec.Local commands get the socket() filter")
		} else {
			w = append(w, "docker group ⇒ Tier A socket unconfined: Landlock below ABI 9 cannot mediate connect() on pathname Unix sockets and the AF_UNIX filter is unsupported on "+runtime.GOARCH)
		}
	}
	if nativeArch == nil {
		msg := "no seccomp filter on " + runtime.GOARCH + ": chmod, chown, utimes and xattr changes outside TMPDIR are not confined"
		if abi < 3 {
			msg += ", nor truncate(2) and open(O_RDONLY|O_TRUNC) (Landlock ABI < 3)"
		}
		w = append(w, msg)
	}
	return w
}

func socketReachable() bool {
	if os.Geteuid() == 0 {
		return true
	}
	if g, err := user.LookupGroup("docker"); err == nil {
		if gids, err := os.Getgroups(); err == nil && slices.Contains(gids, atoi(g.Gid)) {
			return true
		}
	}
	uid := strconv.Itoa(os.Getuid())
	for _, s := range []string{"/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock",
		"/run/user/" + uid + "/docker.sock", "/run/user/" + uid + "/podman/podman.sock"} {
		if unix.Access(s, unix.W_OK) == nil {
			return true
		}
	}
	return false
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return n
}

func (r platformRunner) Prepare(ctx context.Context, spec Spec) (*Prepared, error) {
	if len(spec.WriteRoots) > 0 {
		return nil, ErrProjectUnsupported
	}
	switch spec.Tier {
	case TierB:
		return prepareUnconfined(ctx, spec)
	case TierA:
	default:
		return nil, errors.New("sandbox: unknown tier " + string(spec.Tier))
	}
	if err := validateArgv(spec.Argv); err != nil {
		return nil, err
	}
	if st := r.Status(); !st.Available {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, st.Reason)
	}
	if spec.Loopback || spec.LocalServer {
		return nil, ErrLoopbackUnsupported
	}
	if spec.Local && nativeArch == nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, errNoSeccomp)
	}
	argv0 := spec.Argv[0]
	if filepath.Clean(argv0) != argv0 {
		return nil, fmt.Errorf("sandbox: argv[0] %q must be a clean absolute path", argv0)
	}
	if spec.Env == nil {
		return nil, errors.New("sandbox: tier A needs an explicit environment")
	}
	dir := spec.Dir
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("sandbox: working directory: %w", err)
		}
		dir = wd
	}
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("sandbox: working directory %q must be absolute", dir)
	}

	tmp, removeTmp, err := tierATempDir(spec.Env)
	if err != nil {
		return nil, err
	}
	grants, err := planLinux(spec, argv0, dir, tmp)
	if err != nil {
		removeTmp()
		return nil, err
	}
	env := withTempDir(spec.Env, tmp)
	payload, err := encodeHelperSpec(spec.Argv, env, grants, spec.Local, testMaxABI)
	if err != nil {
		removeTmp()
		return nil, err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		removeTmp()
		return nil, err
	}
	go func() {
		_, _ = pw.Write(payload)
		_ = pw.Close()
	}()

	cmd := exec.CommandContext(ctx, selfExe, HelperArg)
	cmd.Dir = dir
	cmd.Env = env
	cmd.ExtraFiles = []*os.File{pr}
	var once sync.Once
	return &Prepared{Cmd: cmd, TempDir: tmp, Cleanup: func() {
		once.Do(func() {
			_ = pr.Close()
			_ = pw.Close()
			removeTmp()
		})
	}}, nil
}

func planLinux(spec Spec, argv0, dir, tmp string) ([]grant, error) {
	homes, err := tierAHomes(spec.Env)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("sandbox: read mountinfo: %w", err)
	}
	set := protectedPatterns(homes)
	prot := append(set, bindAliases(set, parseMountinfo(string(data)))...)
	prot = append(prot, sandboxDeny...)
	if os.Geteuid() == 0 {
		prot = append(prot, rootSysDeny...)
	}
	p := newPlanner(prot, realHomes(homes), secrets.IsCredentialTarget)
	for _, root := range execRoots {
		p.add(root, accRead|accExec)
	}
	p.add(argv0, accRead|accExec)
	for _, root := range readRoots {
		p.add(root, accRead)
	}
	for _, root := range spec.ReadRoots {
		p.add(root, accRead)
	}
	p.add(dir, accRead)
	for _, d := range devices {
		p.addDevice(d.Path, d.Access)
	}
	p.add(tmp, accRead|accWrite)
	grants, err := p.result()
	if err != nil {
		return nil, err
	}
	if err := mustBeGranted(grants, tmp, accRead|accWrite); err != nil {
		return nil, err
	}
	if err := mustBeGranted(grants, "/dev/null", accRead|accDev); err != nil {
		return nil, err
	}
	return grants, nil
}

var homeSources = []func() (string, error){
	os.UserHomeDir,
	func() (string, error) {
		u, err := user.Current()
		if err != nil {
			return "", err
		}
		return u.HomeDir, nil
	},
}

func tierAHomes(env []string) ([]string, error) {
	var homes []string
	add := func(h string) {
		if h == "" || !filepath.IsAbs(h) {
			return
		}
		if h = filepath.Clean(h); !slices.Contains(homes, h) {
			homes = append(homes, h)
		}
	}
	for _, src := range homeSources {
		if h, err := src(); err == nil {
			add(h)
		}
	}
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "HOME="); ok {
			add(v)
		}
	}
	if len(homes) == 0 {
		return nil, fmt.Errorf("%w: no absolute home directory to protect (HOME unset and no user database entry)", ErrUnavailable)
	}
	return homes, nil
}

func tierATempDir(env []string) (string, func(), error) {
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], "TMPDIR="); ok {
			if reusableTempDir(v) {
				return v, func() {}, nil
			}
			break
		}
	}
	e, err := proc.Env(proc.TierA, proc.EnvOptions{})
	if err != nil {
		return "", nil, fmt.Errorf("sandbox: private TMPDIR: %w", err)
	}
	cleanup := func() { _ = e.Cleanup() }
	if real, err := filepath.EvalSymlinks(e.TempDir); err != nil || real != e.TempDir {
		cleanup()
		return "", nil, fmt.Errorf("sandbox: private TMPDIR %s is not a real path (%s, %v)", e.TempDir, real, err)
	}
	return e.TempDir, cleanup, nil
}

func reusableTempDir(dir string) bool {
	if !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "cvkeharness-") {
		return false
	}
	root, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil || filepath.Dir(dir) != root {
		return false
	}
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir {
		return false
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

func withTempDir(env []string, tmp string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, "TMPDIR=") {
			out = append(out, kv)
		}
	}
	return append(out, "TMPDIR="+tmp)
}
