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

// Linux Tier A: pure-Go Landlock through the __sandbox-exec self re-exec
// helper (helper_linux.go), plan section 2.2.
//
// Prepare plans the grants in the parent ("grant root minus protected set",
// grants.go) and returns an unstarted "/proc/self/exe __sandbox-exec" whose
// fd 3 is a pipe carrying the plan as JSON (byte strings base64-encoded, so
// argv, env and paths reach the helper byte for byte). /proc/self/exe is
// resolved by the kernel at execve time to the running binary, so the
// helper is the same binary even if the file on disk was replaced or
// deleted (upgrade).
//
// Baseline grants:
//
//	read+exec  /usr /bin /sbin /lib /lib64 and argv[0] itself
//	read       /etc (minus protected) /var/log /run/systemd/resolve /proc
//	           /sys /opt /srv, Spec.ReadRoots, the working directory
//	read+write the private per-invocation TMPDIR (0700, see tierATempDir)
//	devices    /dev/null and /dev/tty read+write, /dev/zero /dev/urandom read
//	           (fixed table, granted although /dev itself is denied)
//
// Protected homes: the home-relative protected entries and the dotfile split
// apply to every home the command could see: os.UserHomeDir, the user
// database entry (proc.Env sets the child's HOME from it) and every HOME=
// in Spec.Env. With none of them absolute Prepare fails with ErrUnavailable
// rather than run without ~/.ssh and ~/.cvkeharness confinement.
//
// Credential-named files (.env, *.pem, *.key, id_rsa, .netrc, ...) directly
// inside a granted directory are withheld when the plan is made; deeper or
// later ones are not (Landlock has no name patterns; see planner).
//
// /proc is granted whole so ps, free, uptime and df work. That does not
// expose other processes' secrets: /proc/<pid>/environ, mem, maps, fd/,
// cwd, root and exe go through ptrace_may_access, and Landlock denies
// PTRACE_MODE_READ on any process outside the child's own domain even with
// the same UID (tested). What stays visible is what ps shows anyway
// (cmdline, stat, status).
//
// Writes: only TMPDIR, /dev/null and /dev/tty. Every right the running ABI
// knows is handled, so everything not granted is denied; the seccomp filter
// (seccomp_linux.go) covers what Landlock does not mediate. TCP is not
// handled (Tier A may do network reads) except for Spec.Local commands.
//
// Root (euid 0): the same rules apply (Landlock binds root), /sys's kernel
// interfaces that expose secrets or memory (securityfs, debugfs, tracefs,
// firmware tables, pstore) are denied too, and the helper reduces the
// capability sets to CAP_DAC_OVERRIDE (helper_linux.go).
//
// no_new_privs is always set, so setuid and file-capability helpers (ping
// on some distributions, sudo, su) run without their privileges or fail.

var (
	execRoots = []string{"/usr", "/bin", "/sbin", "/lib", "/lib64"}
	readRoots = []string{"/etc", "/var/log", "/run/systemd/resolve", "/proc", "/sys", "/opt", "/srv"}
	devices   = []grant{
		{Path: "/dev/null", Access: accRead | accDev},
		{Path: "/dev/tty", Access: accRead | accDev},
		{Path: "/dev/zero", Access: accRead},
		{Path: "/dev/urandom", Access: accRead},
	}
	// sandboxDeny extends the protected set for Tier A only: raw devices
	// (cwd == / must not grant /dev/sda) and TLS private key stores root
	// can read.
	sandboxDeny = []string{"/dev", "/etc/ssl/private", "/etc/pki/tls/private"}
	// rootSysDeny extends sandboxDeny under euid 0, where DAC no longer
	// keeps these readable-by-root interfaces private.
	rootSysDeny = []string{"/sys/kernel/security", "/sys/kernel/debug", "/sys/kernel/tracing",
		"/sys/firmware", "/sys/fs/pstore"}
)

const selfExe = "/proc/self/exe"

// testMaxABI, when set by tests, caps the Landlock ABI the helper uses so
// the ABI 1-5 code paths run on a newer kernel.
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

// socketReachable reports whether this user can reach a root-equivalent
// container engine socket: root, a member of the docker group, or write
// access to a known engine socket (rootless engines included).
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
	switch spec.Tier {
	case TierB:
		return prepareUnconfined(ctx, spec)
	case TierA:
	default:
		return nil, errors.New("sandbox: unknown tier " + string(spec.Tier))
	}
	if len(spec.Argv) == 0 {
		return nil, errors.New("sandbox: empty argv")
	}
	if st := r.Status(); !st.Available {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, st.Reason)
	}
	if spec.Loopback {
		return nil, ErrLoopbackUnsupported
	}
	if spec.Local && nativeArch == nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, errNoSeccomp)
	}
	argv0 := spec.Argv[0]
	if !filepath.IsAbs(argv0) || filepath.Clean(argv0) != argv0 {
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
	// The plan can exceed the pipe buffer; write it from a goroutine. If the
	// helper never reads (not started, killed), Cleanup closes both ends and
	// the write fails with EPIPE.
	go func() {
		_, _ = pw.Write(payload)
		_ = pw.Close()
	}()

	cmd := exec.CommandContext(ctx, selfExe, HelperArg)
	cmd.Dir = dir
	cmd.Env = env
	cmd.ExtraFiles = []*os.File{pr} // fd 3 in the helper
	var once sync.Once
	return &Prepared{Cmd: cmd, TempDir: tmp, Cleanup: func() {
		once.Do(func() {
			_ = pr.Close()
			_ = pw.Close()
			removeTmp()
		})
	}}, nil
}

// planLinux computes the grants for one Tier A invocation.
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
	// sandboxDeny is not alias-expanded: it names directories, not the
	// filesystems behind them (Docker masks /proc/kcore with a bind of the
	// /dev tmpfs's null node, which must not split /proc).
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
	// Without /dev/null nearly every shell pipeline and git fails; a plan
	// that lost it is a bug, not a degraded mode.
	if err := mustBeGranted(grants, "/dev/null", accRead|accDev); err != nil {
		return nil, err
	}
	return grants, nil
}

// homeSources are where a Tier A plan looks for the operator's home besides
// the child's HOME (tests replace them).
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

// tierAHomes collects every absolute home the command could treat as its
// own: the parent's $HOME may be unset (systemd, cron) or another user's
// (sudo keeping HOME) while proc.Env gives the child the user database's.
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

// tierATempDir returns the private TMPDIR for one command and its cleanup.
// A TMPDIR in env that proc.Env created for this command is reused (the
// caller owns and removes it): a real directory "cvkeharness-*" directly in
// the real os.TempDir(), owned by us, mode 0700. Otherwise proc.Env creates
// one, with its temp-root checks and a cleanup that never follows symlinks.
// Either way it is a realpath, so the grant names exactly it.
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

// withTempDir returns env with TMPDIR pointing at the sandbox's private
// directory: it is the only writable directory, whatever the caller's
// environment said.
func withTempDir(env []string, tmp string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, "TMPDIR=") {
			out = append(out, kv)
		}
	}
	return append(out, "TMPDIR="+tmp)
}
