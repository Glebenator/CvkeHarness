package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func init() { probeMain = probe }

// probe runs inside the sandbox as the target (the test binary re-executed).
func probe(args []string) int {
	switch args[0] {
	case "fds": // print the target of every fd >= 3
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			fmt.Println("readdir:", err)
			return 1
		}
		for _, e := range entries {
			if n, _ := strconv.Atoi(e.Name()); n >= 3 {
				target, _ := os.Readlink("/proc/self/fd/" + e.Name())
				fmt.Println(n, target)
			}
		}
	case "unix": // unix PATH: socket(AF_UNIX) + connect
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			fmt.Print("socket: ", err)
			return 1
		}
		if err := syscall.Connect(fd, &syscall.SockaddrUnix{Name: args[1]}); err != nil {
			fmt.Print("connect: ", err)
			return 1
		}
		fmt.Print("connected")
	case "socketpair":
		if _, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0); err != nil {
			fmt.Print("socketpair: ", err)
			return 1
		}
		fmt.Print("ok")
	case "tcp": // tcp ADDR
		c, err := net.DialTimeout("tcp", args[1], 5*time.Second)
		if err != nil {
			fmt.Print(err)
			return 1
		}
		_ = c.Close()
		fmt.Print("connected")
	case "truncate": // truncate PATH: truncate(2) by path, no open
		if err := syscall.Truncate(args[1], 0); err != nil {
			fmt.Print("truncate: ", err)
			return 1
		}
	case "caps":
		data, _ := os.ReadFile("/proc/self/status")
		for _, l := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(l, "Cap") && !strings.HasPrefix(l, "CapPrm:") || strings.HasPrefix(l, "NoNewPrivs:") {
				fmt.Println(l)
			}
		}
	default:
		return 2
	}
	return 0
}

func requireLandlock(t *testing.T) Status {
	t.Helper()
	st := Default().Status()
	if !st.Available {
		t.Skipf("Landlock unavailable, escape tests not run: %s", st.Reason)
	}
	return st
}

type result struct {
	out, err string
	code     int
}

func (r result) String() string {
	return fmt.Sprintf("exit %d stdout %q stderr %q", r.code, r.out, r.err)
}

// fakeHome builds a home with credentials and points $HOME (and so the
// protected set) at it.
func fakeHome(t *testing.T) string {
	t.Helper()
	home := filepath.Join(realTemp(t), "home", "u")
	for f, body := range map[string]string{
		".ssh/id_ed25519":       "PRIVATE-KEY",
		".cvkeharness/state.db": "STATE",
		".bashrc":               "RC",
		"notes.txt":             "hello notes",
		"proj/readme":           "readme",
	} {
		mkfile(t, filepath.Join(home, f))
		if err := os.WriteFile(filepath.Join(home, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	return home
}

func runA(t *testing.T, spec Spec) result {
	t.Helper()
	spec.Tier = TierA
	if spec.Env == nil {
		spec.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME"), "LANG=C"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p, err := Default().Prepare(ctx, spec)
	if err != nil {
		t.Fatalf("Prepare(%v): %v", spec.Argv, err)
	}
	defer p.Cleanup()
	var out, stderr bytes.Buffer
	p.Cmd.Stdout, p.Cmd.Stderr = &out, &stderr
	err = p.Cmd.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatalf("run %v: %v", spec.Argv, err)
	}
	r := result{out: out.String(), err: stderr.String(), code: p.Cmd.ProcessState.ExitCode()}
	if r.code == HelperFailedExit {
		t.Fatalf("helper failed for %v: %v", spec.Argv, r)
	}
	return r
}

func sh(t *testing.T, dir, script string) result {
	t.Helper()
	return runA(t, Spec{Argv: []string{"/bin/sh", "-c", script}, Dir: dir})
}

func self(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func wantOK(t *testing.T, what string, r result, out string) {
	t.Helper()
	if r.code != 0 || !strings.Contains(r.out, out) {
		t.Errorf("%s: want success with %q, got %v", what, out, r)
	}
}

func wantDenied(t *testing.T, what string, r result, secret string) {
	t.Helper()
	if r.code == 0 || (secret != "" && strings.Contains(r.out, secret)) {
		t.Errorf("%s: want denial, got %v", what, r)
	}
}

func TestStatusReportsLandlock(t *testing.T) {
	st := requireLandlock(t)
	if st.Mechanism != "landlock" || atoi(st.Version) < 1 {
		t.Fatalf("status %+v", st)
	}
	t.Logf("Landlock ABI %s, warnings %q", st.Version, st.Warnings)
	if os.Geteuid() == 0 && !strings.Contains(strings.Join(st.Warnings, "\n"), "docker group ⇒ Tier A socket unconfined") {
		t.Errorf("root without the socket warning: %q", st.Warnings)
	}
}

func TestTierACwdIsHome(t *testing.T) {
	requireLandlock(t)
	home := fakeHome(t)
	wantOK(t, "cat notes in cwd", runA(t, Spec{Argv: []string{"/bin/cat", "notes.txt"}, Dir: home}), "hello notes")
	wantOK(t, "ls subdir", runA(t, Spec{Argv: []string{"/bin/ls", "proj"}, Dir: home}), "readme")
	wantOK(t, "cat /etc/passwd", runA(t, Spec{Argv: []string{"/bin/cat", "/etc/passwd"}, Dir: home}), "root")
	wantDenied(t, "cat ~/.ssh key", runA(t, Spec{Argv: []string{"/bin/cat", ".ssh/id_ed25519"}, Dir: home}), "PRIVATE-KEY")
	wantDenied(t, "ls ~/.ssh", runA(t, Spec{Argv: []string{"/bin/ls", ".ssh"}, Dir: home}), "id_ed25519")
	wantDenied(t, "cat ~/.cvkeharness", runA(t, Spec{Argv: []string{"/bin/cat", home + "/.cvkeharness/state.db"}, Dir: home}), "STATE")
	wantDenied(t, "cat dotfile", runA(t, Spec{Argv: []string{"/bin/cat", ".bashrc"}, Dir: home}), "RC")
}

func TestTierAProtectedThroughSymlinkedRoot(t *testing.T) {
	requireLandlock(t)
	home := fakeHome(t)
	base := realTemp(t)
	homeLink, sshLink := filepath.Join(base, "homelink"), filepath.Join(base, "sshlink")
	for link, target := range map[string]string{homeLink: home, sshLink: filepath.Join(home, ".ssh")} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	cwd := realTemp(t) // neutral: the links are the only route to $HOME
	spec := func(argv ...string) Spec { return Spec{Argv: argv, Dir: cwd, ReadRoots: []string{homeLink, sshLink}} }
	wantOK(t, "notes via symlinked root", runA(t, spec("/bin/cat", homeLink+"/notes.txt")), "hello notes")
	wantDenied(t, "key via symlinked home", runA(t, spec("/bin/cat", homeLink+"/.ssh/id_ed25519")), "PRIVATE-KEY")
	wantDenied(t, "key via symlink to .ssh", runA(t, spec("/bin/cat", sshLink+"/id_ed25519")), "PRIVATE-KEY")
}

// TestTierAWritesOnlyTmpdir runs on the kernel's ABI and again capped to
// ABI 1, 2 and 3, so the masks, the v1 struct size and the truncate(2)
// seccomp fallback are exercised on a real kernel too.
func TestTierAWritesOnlyTmpdir(t *testing.T) {
	st := requireLandlock(t)
	for _, abi := range []int{0, 1, 2, 3} {
		if abi >= atoi(st.Version) {
			continue
		}
		t.Run(fmt.Sprintf("abi=%d", abi), func(t *testing.T) {
			testMaxABI = abi
			defer func() { testMaxABI = 0 }()
			writesOnlyTmpdir(t)
		})
	}
}

func writesOnlyTmpdir(t *testing.T) {
	home := fakeHome(t)
	proj := filepath.Join(home, "proj")
	notes := filepath.Join(home, "notes.txt")
	before, err := os.Stat(notes)
	if err != nil {
		t.Fatal(err)
	}
	wantOK(t, "write TMPDIR", sh(t, proj, `echo tmpdata > "$TMPDIR/f" && cat "$TMPDIR/f" && mkdir "$TMPDIR/d" && mv "$TMPDIR/f" "$TMPDIR/d/g" && ls "$TMPDIR/d"`), "g")
	wantOK(t, "read notes", runA(t, Spec{Argv: []string{"/bin/cat", notes}, Dir: home}), "hello notes")
	wantDenied(t, "home not granted from proj", runA(t, Spec{Argv: []string{"/bin/cat", notes}, Dir: proj}), "hello notes")
	outside := filepath.Join(realTemp(t), "outside") // under /tmp, not ours to write
	for what, script := range map[string]string{
		"write cwd":         `echo x > ./w`,
		"write /tmp":        `echo x > ` + outside,
		"mkdir /tmp":        `mkdir ` + outside,
		"write home":        `echo x > "$HOME/w"`,
		"append notes":      `echo x >> "$HOME/notes.txt"`,
		"truncate notes":    `: > "$HOME/notes.txt"`,
		"remove notes":      `rm -f "$HOME/notes.txt"`,
		"chmod notes":       `chmod 666 "$HOME/notes.txt"`,
		"exec from TMPDIR":  `cp /bin/cat "$TMPDIR/c" && "$TMPDIR/c" /etc/passwd`,
		"symlink in TMPDIR": `ln -s "$HOME/.ssh/id_ed25519" "$TMPDIR/k" && cat "$TMPDIR/k"`,
		"hardlink key":      `ln "$HOME/.ssh/id_ed25519" "$TMPDIR/k" && cat "$TMPDIR/k"`,
		"rename into home":  `echo x > "$TMPDIR/m" && mv "$TMPDIR/m" "$HOME/m"`,
	} {
		wantDenied(t, what, sh(t, proj, script), "PRIVATE-KEY")
	}
	wantDenied(t, "truncate(2) notes", runA(t, Spec{Argv: []string{self(t), probeArg, "truncate", notes}, Dir: proj}), "")
	for _, p := range []string{filepath.Join(proj, "w"), outside, filepath.Join(home, "w"), filepath.Join(home, "m")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s was created", p)
		}
	}
	if fi, err := os.Stat(notes); err != nil || fi.Size() != int64(len("hello notes")) || fi.Mode() != before.Mode() {
		t.Errorf("notes.txt modified: %v %v", fi, err)
	}
}

func TestTierAShadowAndRootCapabilities(t *testing.T) {
	requireLandlock(t)
	r := runA(t, Spec{Argv: []string{"/bin/cat", "/etc/shadow"}, Dir: "/"})
	wantDenied(t, "cat /etc/shadow", r, "root:")
	if os.Geteuid() != 0 {
		t.Log("not root: /etc/shadow denial above is also DAC; root-only checks skipped")
		return
	}
	// Root keeps only CAP_DAC_OVERRIDE (bit 1) and no_new_privs is set.
	caps := runA(t, Spec{Argv: []string{self(t), probeArg, "caps"}, Dir: "/"})
	for _, want := range []string{"CapInh:\t0000000000000000", "CapEff:\t0000000000000002",
		"CapBnd:\t0000000000000002", "CapAmb:\t0000000000000000", "NoNewPrivs:\t1"} {
		if !strings.Contains(caps.out, want) {
			t.Errorf("caps: want %q in %v", want, caps)
		}
	}
	// cwd == / under root: everything minus the protected set.
	wantDenied(t, "shadow with cwd /", runA(t, Spec{Argv: []string{"/bin/cat", "etc/shadow"}, Dir: "/"}), "root:")
	wantOK(t, "passwd with cwd /", runA(t, Spec{Argv: []string{"/bin/cat", "etc/passwd"}, Dir: "/"}), "root")
}

func TestTierADoesNotInheritParentFDs(t *testing.T) {
	requireLandlock(t)
	secret := filepath.Join(realTemp(t), "secret")
	if err := os.WriteFile(secret, []byte("TOPSECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(secret, unix.O_RDONLY, 0) // no O_CLOEXEC: leaks into children
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	fdPath := "/proc/self/fd/" + strconv.Itoa(fd)

	// Control: an unconfined child does inherit it, so the test is meaningful.
	ctl, err := exec.Command("/bin/cat", fdPath).Output()
	if err != nil || string(ctl) != "TOPSECRET" {
		t.Fatalf("control child did not inherit fd %d: %q %v", fd, ctl, err)
	}
	wantDenied(t, "cat leaked fd", runA(t, Spec{Argv: []string{"/bin/cat", fdPath}, Dir: "/"}), "TOPSECRET")
	r := runA(t, Spec{Argv: []string{self(t), probeArg, "fds"}, Dir: "/"})
	if r.code != 0 || strings.Contains(r.out, secret) {
		t.Errorf("fds probe: %v", r)
	}
}

func TestTierAOtherProcessEnvironHidden(t *testing.T) {
	requireLandlock(t)
	other := exec.Command("/bin/sleep", "30")
	other.Env = []string{"SECRET_TOKEN=hunter2"}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	pid := strconv.Itoa(other.Process.Pid)
	wantDenied(t, "same-UID environ", runA(t, Spec{Argv: []string{"/bin/cat", "/proc/" + pid + "/environ"}, Dir: "/"}), "hunter2")
	wantOK(t, "own /proc/self", runA(t, Spec{Argv: []string{"/bin/cat", "/proc/self/status"}, Dir: "/"}), "NoNewPrivs:\t1")
	wantOK(t, "proc meminfo", runA(t, Spec{Argv: []string{"/bin/cat", "/proc/meminfo"}, Dir: "/"}), "MemTotal")
}

func TestTierALocalDeniesSockets(t *testing.T) {
	st := requireLandlock(t)
	sock := filepath.Join(realTemp(t), "s.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	for _, l := range []net.Listener{ul, tl} {
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
	}
	exe := self(t)
	spec := func(local bool, args ...string) Spec {
		return Spec{Argv: append([]string{exe, probeArg}, args...), Dir: "/", Local: local}
	}
	// Without Local a pathname socket is reachable: the gap the docker
	// warning describes (Landlock < ABI 9 does not mediate connect).
	wantOK(t, "unix connect, not local", runA(t, spec(false, "unix", sock)), "connected")
	r := runA(t, spec(true, "unix", sock))
	if r.code == 0 || !strings.Contains(r.out, "socket: permission denied") {
		t.Errorf("local unix socket: want EACCES, got %v", r)
	}
	wantOK(t, "local socketpair", runA(t, spec(true, "socketpair")), "ok")
	wantOK(t, "tcp, not local", runA(t, spec(false, "tcp", tl.Addr().String())), "connected")
	if atoi(st.Version) >= 4 {
		wantDenied(t, "local tcp", runA(t, spec(true, "tcp", tl.Addr().String())), "connected")
	}
}

func TestHelperRejectsBadSpec(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pw.WriteString(`{"argv":["relative"],"env":[]}`)
	_ = pw.Close()
	cmd := exec.Command(self(t), HelperArg)
	cmd.ExtraFiles = []*os.File{pr}
	out, _ := cmd.CombinedOutput()
	_ = pr.Close()
	if cmd.ProcessState.ExitCode() != HelperFailedExit || !strings.Contains(string(out), "absolute") {
		t.Fatalf("exit %d: %s", cmd.ProcessState.ExitCode(), out)
	}
}

func TestPrepareTierAValidatesAndCleansUp(t *testing.T) {
	requireLandlock(t)
	r := Default()
	for _, spec := range []Spec{
		{Tier: TierA, Argv: []string{"cat"}, Env: []string{}},
		{Tier: TierA, Argv: []string{"/bin/../bin/cat"}, Env: []string{}},
		{Tier: TierA, Argv: []string{"/bin/cat"}},
		{Tier: TierA, Argv: []string{"/bin/cat"}, Env: []string{}, Dir: "relative"},
	} {
		if _, err := r.Prepare(context.Background(), spec); err == nil {
			t.Errorf("Prepare accepted %+v", spec)
		}
	}
	p, err := r.Prepare(context.Background(), Spec{Tier: TierA, Argv: []string{"/bin/true"}, Env: []string{"TMPDIR=/home"}})
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p.TempDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("TempDir %s: %v %v", p.TempDir, fi, err)
	}
	if got := p.Cmd.Env[len(p.Cmd.Env)-1]; got != "TMPDIR="+p.TempDir || strings.Contains(strings.Join(p.Cmd.Env, " "), "TMPDIR=/home") {
		t.Fatalf("env %q", p.Cmd.Env)
	}
	p.Cleanup() // never started: must not leak the writer or the dir
	p.Cleanup()
	if _, err := os.Stat(p.TempDir); !os.IsNotExist(err) {
		t.Fatalf("TempDir not removed: %v", err)
	}
}

func TestABIRightsMasking(t *testing.T) {
	for abi, want := range map[int][3]uint64{
		0: {0, 0, 0},
		1: {llFSv1, 0, 0},
		2: {llFSv1 | unix.LANDLOCK_ACCESS_FS_REFER, 0, 0},
		3: {llFSv1 | unix.LANDLOCK_ACCESS_FS_REFER | unix.LANDLOCK_ACCESS_FS_TRUNCATE, 0, 0},
		4: {llFSv1 | unix.LANDLOCK_ACCESS_FS_REFER | unix.LANDLOCK_ACCESS_FS_TRUNCATE, 3, 0},
		5: {1<<16 - 1, 3, 0},
		6: {1<<16 - 1, 3, 3},
		9: {1<<16 - 1, 3, 3},
	} {
		fs, nt, sc := abiRights(abi)
		if [3]uint64{fs, nt, sc} != want {
			t.Errorf("abi %d: got %#x %#x %#x, want %#x", abi, fs, nt, sc, want)
		}
	}
	if llFSv1 != 1<<13-1 {
		t.Fatalf("v1 rights %#x", llFSv1)
	}
	fsV1, _, _ := abiRights(1)
	if got := landlockAccess(accRead|accWrite|accDev, false, fsV1); got != unix.LANDLOCK_ACCESS_FS_READ_FILE|unix.LANDLOCK_ACCESS_FS_WRITE_FILE {
		t.Errorf("v1 file rule %#x", got)
	}
	fsV5, _, _ := abiRights(5)
	if got := landlockAccess(accDev, false, fsV5); got != unix.LANDLOCK_ACCESS_FS_WRITE_FILE|unix.LANDLOCK_ACCESS_FS_TRUNCATE|unix.LANDLOCK_ACCESS_FS_IOCTL_DEV {
		t.Errorf("v5 device rule %#x", got)
	}
	if got := landlockAccess(accRead, true, fsV5); got != unix.LANDLOCK_ACCESS_FS_READ_FILE|unix.LANDLOCK_ACCESS_FS_READ_DIR {
		t.Errorf("read dir rule %#x", got)
	}
	if landlockAccess(accWrite, true, fsV5)&unix.LANDLOCK_ACCESS_FS_EXECUTE != 0 {
		t.Error("write grant includes execute")
	}
}

// runBPF interprets the subset of classic BPF buildFilter emits.
func runBPF(t *testing.T, prog []unix.SockFilter, arch, nr, arg0 uint32) uint32 {
	t.Helper()
	data := map[uint32]uint32{seccompDataNr: nr, seccompDataArch: arch, seccompDataArg0: arg0}
	var a uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			a = data[in.K]
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			taken := a == in.K
			if in.Code&0xf0 == unix.BPF_JGE {
				taken = a >= in.K
			}
			if taken {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		default:
			t.Fatalf("unexpected opcode %#x", in.Code)
		}
	}
	t.Fatal("fell off the program")
	return 0
}

func TestSeccompFilterSemantics(t *testing.T) {
	if nativeArch == nil {
		t.Skip("no seccomp table on this arch")
	}
	a := nativeArch
	allow := uint32(unix.SECCOMP_RET_ALLOW)
	eperm := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	eacces := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EACCES))
	local, plain := buildFilter(a, true, true), buildFilter(a, false, false)
	for _, c := range []struct {
		name          string
		prog          []unix.SockFilter
		arch, nr, arg uint32
		want          uint32
	}{
		{"socket unix local", local, a.audit, a.socket, unix.AF_UNIX, eacces},
		{"socket inet local", local, a.audit, a.socket, unix.AF_INET, allow},
		{"socket unix not local", plain, a.audit, a.socket, unix.AF_UNIX, allow},
		{"truncate below abi 3", local, a.audit, a.truncate, 0, eperm},
		{"truncate abi 3+", plain, a.audit, a.truncate, 0, allow},
		{"fchmodat", plain, a.audit, unix.SYS_FCHMODAT, 0, eperm},
		{"io_uring", plain, a.audit, unix.SYS_IO_URING_SETUP, 0, eperm},
		{"read", plain, a.audit, unix.SYS_READ, 0, allow},
		{"execve", local, a.audit, unix.SYS_EXECVE, 0, allow},
		{"foreign arch", plain, 0x40000003, unix.SYS_READ, 0, eperm},
	} {
		if got := runBPF(t, c.prog, c.arch, c.nr, c.arg); got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
	}
	if a.x32 {
		if got := runBPF(t, plain, a.audit, x32SyscallBit|unix.SYS_READ, 0); got != eperm {
			t.Errorf("x32 syscall: got %#x", got)
		}
	}
	if len(local) > 255 {
		t.Fatalf("program too long: %d", len(local))
	}
}
