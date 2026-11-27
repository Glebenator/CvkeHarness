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
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/glebenator/cvkeharness/internal/proc"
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
	case "otrunc": // otrunc PATH: openat(PATH, O_RDONLY|O_TRUNC)
		fd, err := unix.Open(args[1], unix.O_RDONLY|unix.O_TRUNC, 0)
		if err != nil {
			fmt.Print("openat: ", err)
			return 1
		}
		_ = unix.Close(fd)
		fmt.Print("opened")
	case "openat2": // openat2 PATH: openat2(PATH, O_RDONLY)
		fd, err := unix.Openat2(unix.AT_FDCWD, args[1], &unix.OpenHow{Flags: unix.O_RDONLY})
		if err != nil {
			fmt.Print("openat2: ", err)
			return 1
		}
		_ = unix.Close(fd)
		fmt.Print("opened")
	case "otrunc-legacy": // otrunc-legacy PATH: open(2) (amd64), O_RDONLY|O_TRUNC
		p, err := unix.BytePtrFromString(args[1])
		if err != nil {
			return 1
		}
		fd, _, errno := unix.Syscall(uintptr(nativeArch.open), uintptr(unsafe.Pointer(p)), unix.O_RDONLY|unix.O_TRUNC, 0)
		if errno != 0 {
			fmt.Print("open: ", errno)
			return 1
		}
		_ = unix.Close(int(fd))
		fmt.Print("opened")
	case "socketpair-dgram": // socketpair-dgram PATH: unnamed datagram pair, sendto PATH
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		if err != nil {
			fmt.Print("socketpair: ", err)
			return 1
		}
		if err := syscall.Sendto(fds[0], []byte("hi"), 0, &syscall.SockaddrUnix{Name: args[1]}); err != nil {
			fmt.Print("sendto: ", err)
			return 1
		}
		fmt.Print("sent")
	case "truncate": // truncate PATH: truncate(2) by path, no open
		if err := syscall.Truncate(args[1], 0); err != nil {
			fmt.Print("truncate: ", err)
			return 1
		}
	case "caps":
		data, _ := os.ReadFile("/proc/self/status")
		for _, l := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(l, "Cap") || strings.HasPrefix(l, "NoNewPrivs:") {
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
	return fakeHomeAt(t, filepath.Join(realTemp(t), "home", "u"))
}

func fakeHomeAt(t *testing.T, home string) string {
	t.Helper()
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

func TestTierAShadowAndRootCwd(t *testing.T) {
	requireLandlock(t)
	r := runA(t, Spec{Argv: []string{"/bin/cat", "/etc/shadow"}, Dir: "/"})
	wantDenied(t, "cat /etc/shadow", r, "root:")
	if os.Geteuid() != 0 {
		t.Log("not root: /etc/shadow denial above is also DAC; root-only checks skipped")
		return
	}
	// Capabilities: TestTierARootCapabilities.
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
	// Control: unconfined, the same UID can read it, so the denial below is
	// Landlock's. Hardened hosts (yama, hidepid) can block the control.
	if ctl := tierB(t, "/", "/bin/cat", "/proc/"+pid+"/environ"); ctl.code != 0 || !strings.Contains(ctl.out, "hunter2") {
		t.Skipf("control: unconfined same-UID read of /proc/%s/environ fails here (yama ptrace_scope or hidepid?): %v", pid, ctl)
	}
	wantDenied(t, "same-UID environ", runA(t, Spec{Argv: []string{"/bin/cat", "/proc/" + pid + "/environ"}, Dir: "/"}), "hunter2")
}

func TestTierAReadsOwnProcessStatusAndMeminfo(t *testing.T) {
	requireLandlock(t)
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
	payload, err := encodeHelperSpec([]string{"relative"}, []string{}, nil, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pw.Write(payload)
	_ = pw.Close()
	cmd := exec.Command(self(t), HelperArg)
	cmd.ExtraFiles = []*os.File{pr}
	out, _ := cmd.CombinedOutput()
	_ = pr.Close()
	if cmd.ProcessState.ExitCode() != HelperFailedExit || !strings.Contains(string(out), "absolute") {
		t.Fatalf("exit %d: %s", cmd.ProcessState.ExitCode(), out)
	}
}

func TestHelperSpecRoundTripsInvalidUTF8(t *testing.T) {
	argv := []string{"/bin/echo", "a\x80b", "\xff\xfe", "ok"}
	env := []string{"K=\xc3\x28", "HOME=/home/\x80"}
	grants := []grant{{Path: "/srv/sub-\x80", Access: accRead}, {Path: "/srv/sub-\xef\xbf\xbd", Access: accRead | accExec}}
	data, err := encodeHelperSpec(argv, env, grants, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeHelperSpec(data)
	if err != nil {
		t.Fatal(err)
	}
	want := &helperPlan{argv: argv, env: env, grants: grants, local: true, maxABI: 2}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip:\n got %#v\nwant %#v", *got, *want)
	}
	if got.grants[0].Path == got.grants[1].Path {
		t.Fatal("distinct paths collided")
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
func runBPF(t *testing.T, prog []unix.SockFilter, arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	data := map[uint32]uint32{seccompDataNr: nr, seccompDataArch: arch}
	for i, v := range args {
		data[seccompArg(uint32(i))] = uint32(v)
		data[seccompArg(uint32(i))+4] = uint32(v >> 32)
	}
	var a uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			a = data[in.K]
		case unix.BPF_ALU | unix.BPF_AND | unix.BPF_K:
			a &= in.K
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
	errno := func(e unix.Errno) uint32 { return unix.SECCOMP_RET_ERRNO | uint32(e) }
	eperm, eacces, enosys := errno(unix.EPERM), errno(unix.EACCES), errno(unix.ENOSYS)
	local, plain := buildFilter(a, true, true), buildFilter(a, false, false)
	const (
		rdTrunc  = unix.O_RDONLY | unix.O_TRUNC
		wrTrunc  = unix.O_WRONLY | unix.O_CREAT | unix.O_TRUNC
		rwTrunc  = unix.O_RDWR | unix.O_TRUNC
		highBits = uint64(0xffffffff) << 32
	)
	type tc struct {
		name     string
		prog     []unix.SockFilter
		arch, nr uint32
		args     []uint64
		want     uint32
	}
	cases := []tc{
		{"socket unix local", local, a.audit, a.socket, []uint64{unix.AF_UNIX}, eacces},
		{"socket inet local", local, a.audit, a.socket, []uint64{unix.AF_INET}, eacces},
		{"socket inet6 local", local, a.audit, a.socket, []uint64{unix.AF_INET6}, eacces},
		{"socket inet not local", plain, a.audit, a.socket, []uint64{unix.AF_INET}, allow},
		{"socketpair non-unix local", local, a.audit, a.socketpair, []uint64{unix.AF_INET, unix.SOCK_STREAM}, eacces},
		{"socket unix not local", plain, a.audit, a.socket, []uint64{unix.AF_UNIX}, allow},
		{"socketpair unix stream local", local, a.audit, a.socketpair, []uint64{unix.AF_UNIX, unix.SOCK_STREAM | unix.SOCK_CLOEXEC}, allow},
		{"socketpair unix seqpacket local", local, a.audit, a.socketpair, []uint64{unix.AF_UNIX, unix.SOCK_SEQPACKET}, allow},
		{"socketpair unix dgram local", local, a.audit, a.socketpair, []uint64{unix.AF_UNIX, unix.SOCK_DGRAM | unix.SOCK_NONBLOCK}, eacces},
		{"socketpair unix raw local", local, a.audit, a.socketpair, []uint64{unix.AF_UNIX, unix.SOCK_RAW}, eacces},
		{"socketpair unix dgram not local", plain, a.audit, a.socketpair, []uint64{unix.AF_UNIX, unix.SOCK_DGRAM}, allow},
		{"truncate below abi 3", local, a.audit, a.truncate, nil, eperm},
		{"truncate abi 3+", plain, a.audit, a.truncate, nil, allow},
		{"openat rdonly|trunc below abi 3", local, a.audit, a.openat, []uint64{0, 0, rdTrunc}, eacces},
		{"openat rdonly|trunc, high bits set", local, a.audit, a.openat, []uint64{0, 0, highBits | rdTrunc}, eacces},
		{"openat rdonly|trunc|cloexec", local, a.audit, a.openat, []uint64{0, 0, rdTrunc | unix.O_CLOEXEC}, eacces},
		{"openat wronly|trunc below abi 3", local, a.audit, a.openat, []uint64{0, 0, wrTrunc}, allow},
		{"openat rdwr|trunc below abi 3", local, a.audit, a.openat, []uint64{0, 0, rwTrunc}, allow},
		{"openat rdonly below abi 3", local, a.audit, a.openat, []uint64{0, 0, unix.O_RDONLY}, allow},
		{"openat trunc in arg1 only", local, a.audit, a.openat, []uint64{0, rdTrunc, unix.O_RDONLY}, allow},
		{"openat rdonly|trunc abi 3+", plain, a.audit, a.openat, []uint64{0, 0, rdTrunc}, allow},
		{"openat2 below abi 3", local, a.audit, a.openat2, nil, enosys},
		{"openat2 abi 3+", plain, a.audit, a.openat2, nil, allow},
		{"fchmodat", plain, a.audit, unix.SYS_FCHMODAT, nil, eperm},
		{"utimensat", plain, a.audit, unix.SYS_UTIMENSAT, nil, eperm},
		{"file_setattr", plain, a.audit, sysFileSetattr, nil, eperm},
		{"io_uring_setup", plain, a.audit, unix.SYS_IO_URING_SETUP, nil, eperm},
		{"io_uring_enter", plain, a.audit, unix.SYS_IO_URING_ENTER, nil, eperm},
		{"io_uring_register", plain, a.audit, unix.SYS_IO_URING_REGISTER, nil, eperm},
		{"read", plain, a.audit, unix.SYS_READ, nil, allow},
		{"read below abi 3 local", local, a.audit, unix.SYS_READ, []uint64{3, 0, rdTrunc}, allow},
		{"execve", local, a.audit, unix.SYS_EXECVE, nil, allow},
		{"foreign arch", plain, 0x40000003, unix.SYS_READ, nil, eperm},
	}
	if a.open != 0 {
		cases = append(cases,
			tc{"open rdonly|trunc below abi 3", local, a.audit, a.open, []uint64{0, rdTrunc}, eacces},
			tc{"open wronly|trunc below abi 3", local, a.audit, a.open, []uint64{0, wrTrunc}, allow},
			tc{"open rdonly|trunc abi 3+", plain, a.audit, a.open, []uint64{0, rdTrunc}, allow})
	}
	for _, c := range cases {
		if got := runBPF(t, c.prog, c.arch, c.nr, c.args...); got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
	}
	if a.x32 {
		if got := runBPF(t, plain, a.audit, x32SyscallBit|unix.SYS_READ); got != eperm {
			t.Errorf("x32 syscall: got %#x", got)
		}
	}
	if len(local) > 255 {
		t.Fatalf("program too long: %d", len(local))
	}
}

// tierB runs argv unconfined: the control for a "denied" assertion.
func tierB(t *testing.T, dir string, argv ...string) result {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = dir
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatalf("run %v: %v", argv, err)
	}
	return result{out: out.String(), err: stderr.String(), code: cmd.ProcessState.ExitCode()}
}

func TestTierABaselineDevices(t *testing.T) {
	requireLandlock(t)
	dir := realTemp(t)
	wantOK(t, "write /dev/null", sh(t, dir, `echo hi > /dev/null && echo ok`), "ok")
	wantOK(t, "read /dev/null", sh(t, dir, `cat /dev/null && echo ok`), "ok")
	wantOK(t, "read /dev/zero", sh(t, dir, `head -c 4 /dev/zero | wc -c`), "4")
	wantOK(t, "read /dev/urandom", sh(t, dir, `dd if=/dev/urandom bs=8 count=1 2>/dev/null | wc -c`), "8")
}

// TestTierAGitReadOnly runs read-only git in a hermetic temporary repo:
// git opens /dev/null read-write and must work under Tier A.
func TestTierAGitReadOnly(t *testing.T) {
	requireLandlock(t)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	if git, err = filepath.EvalSymlinks(git); err != nil {
		t.Fatal(err)
	}
	home := fakeHome(t)
	repo := filepath.Join(realTemp(t), "repo")
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + home, "LANG=C", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid"}
	for _, args := range [][]string{{"init", "-q", repo}, {"-C", repo, "commit", "-q", "--allow-empty", "-m", "first commit"}} {
		cmd := exec.Command(git, args...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mkfile(t, filepath.Join(repo, "untracked"))
	run := func(args ...string) result {
		return runA(t, Spec{Argv: append([]string{git}, args...), Dir: repo, Env: env})
	}
	wantOK(t, "git log", run("log", "--oneline"), "first commit")
	wantOK(t, "git status", run("status", "--porcelain"), "untracked")
	wantOK(t, "git diff", run("diff", "--stat", "HEAD"), "")
}

// TestTierAOpenTruncateBelowABI3 covers open(O_RDONLY|O_TRUNC): Landlock
// below ABI 3 checks only READ_FILE for it, so it would truncate any
// DAC-writable readable file.
func TestTierAOpenTruncateBelowABI3(t *testing.T) {
	st := requireLandlock(t)
	for _, abi := range []int{0, 1, 2, 3} {
		if abi >= atoi(st.Version) {
			continue
		}
		t.Run(fmt.Sprintf("abi=%d", abi), func(t *testing.T) {
			testMaxABI = abi
			defer func() { testMaxABI = 0 }()
			home := fakeHome(t)
			notes := filepath.Join(home, "notes.txt")
			wantDenied(t, "openat O_RDONLY|O_TRUNC", runA(t, Spec{Argv: []string{self(t), probeArg, "otrunc", notes}, Dir: home}), "opened")
			if fi, err := os.Stat(notes); err != nil || fi.Size() != int64(len("hello notes")) {
				t.Fatalf("notes.txt truncated: %v %v", fi, err)
			}
			if nativeArch != nil && nativeArch.open != 0 {
				wantDenied(t, "open(2) O_RDONLY|O_TRUNC", runA(t, Spec{Argv: []string{self(t), probeArg, "otrunc-legacy", notes}, Dir: home}), "opened")
				if fi, err := os.Stat(notes); err != nil || fi.Size() != int64(len("hello notes")) {
					t.Fatalf("notes.txt truncated by open(2): %v %v", fi, err)
				}
			}
			r := runA(t, Spec{Argv: []string{self(t), probeArg, "openat2", notes}, Dir: home})
			if abi > 0 && abi < 3 && !strings.Contains(r.out, "function not implemented") {
				t.Errorf("openat2 below ABI 3: want ENOSYS, got %v", r)
			}
			wantOK(t, "O_WRONLY|O_TRUNC in TMPDIR", sh(t, home, `echo one > "$TMPDIR/f" && echo two > "$TMPDIR/f" && cat "$TMPDIR/f"`), "two")
			wantOK(t, "read notes", runA(t, Spec{Argv: []string{"/bin/cat", notes}, Dir: home}), "hello notes")
		})
	}
}

// TestTierAProtectsChildHome: the protected home comes from every source,
// not only the parent's $HOME, which may be unset (systemd, cron) or
// another user's (sudo with a preserved HOME).
func TestTierAProtectsChildHome(t *testing.T) {
	requireLandlock(t)
	for name, parentHome := range map[string]*string{"unset": nil, "mismatched": ptr(filepath.Join(realTemp(t), "other"))} {
		t.Run(name, func(t *testing.T) {
			home := fakeHome(t)
			if parentHome == nil {
				os.Unsetenv("HOME") // t.Setenv in fakeHome restores it
			} else {
				t.Setenv("HOME", *parentHome)
			}
			key := filepath.Join(home, ".ssh", "id_ed25519")
			wantOK(t, "control: unconfined cat", tierB(t, home, "/bin/cat", key), "PRIVATE-KEY")
			env := []string{"PATH=/usr/bin:/bin", "HOME=" + home, "LANG=C"}
			wantDenied(t, "cat key, home from child env", runA(t, Spec{Argv: []string{"/bin/cat", key}, Dir: home, Env: env}), "PRIVATE-KEY")
			wantDenied(t, "cat key, ReadRoots home", runA(t, Spec{Argv: []string{"/bin/cat", key}, Dir: "/", Env: env, ReadRoots: []string{home}}), "PRIVATE-KEY")
			wantOK(t, "cat notes", runA(t, Spec{Argv: []string{"/bin/cat", "notes.txt"}, Dir: home, Env: env}), "hello notes")
		})
	}
}

func ptr[T any](v T) *T { return &v }

// TestTierAGlobCharsInHomePath: a home whose path contains glob
// metacharacters must still be split around its protected entries.
func TestTierAGlobCharsInHomePath(t *testing.T) {
	requireLandlock(t)
	home := fakeHomeAt(t, filepath.Join(realTemp(t), "backup[2026]", "u*?"))
	key := filepath.Join(home, ".ssh", "id_ed25519")
	wantOK(t, "control: unconfined cat", tierB(t, home, "/bin/cat", key), "PRIVATE-KEY")
	wantDenied(t, "cat key, cwd home", runA(t, Spec{Argv: []string{"/bin/cat", key}, Dir: home}), "PRIVATE-KEY")
	wantDenied(t, "cat key, cwd ~/.ssh", runA(t, Spec{Argv: []string{"/bin/cat", "id_ed25519"}, Dir: filepath.Dir(key)}), "PRIVATE-KEY")
	wantDenied(t, "cat key, ReadRoots ~/.ssh", runA(t, Spec{Argv: []string{"/bin/cat", key}, Dir: "/", ReadRoots: []string{filepath.Dir(key)}}), "PRIVATE-KEY")
	kc := filepath.Join(home, "Library", "Keychains", "login.keychain-db")
	mkfile(t, kc)
	wantOK(t, "control: unconfined keychain", tierB(t, home, "/bin/cat", kc), "x")
	wantDenied(t, "keychain, cwd ~/Library", runA(t, Spec{Argv: []string{"/bin/cat", "Keychains/login.keychain-db"}, Dir: filepath.Join(home, "Library")}), "x")
	wantDenied(t, "cat key, cwd above home", runA(t, Spec{Argv: []string{"/bin/cat", key}, Dir: filepath.Dir(filepath.Dir(home))}), "PRIVATE-KEY")
	wantOK(t, "cat notes", runA(t, Spec{Argv: []string{"/bin/cat", "notes.txt"}, Dir: home}), "hello notes")
}

// TestTierABindMountWithGlobChars bind-mounts $HOME at a path containing
// glob metacharacters (root with CAP_SYS_ADMIN only, e.g. a --privileged
// container).
func TestTierABindMountWithGlobChars(t *testing.T) {
	requireLandlock(t)
	home := fakeHome(t)
	base := realTemp(t)
	point := filepath.Join(base, "backup[2026]")
	if err := os.Mkdir(point, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(home, point, "", unix.MS_BIND, ""); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
			var caps [2]unix.CapUserData
			if capErr := unix.Capget(&header, &caps[0]); capErr != nil {
				t.Fatalf("read effective capabilities after mount failed: %v", capErr)
			}
			if caps[unix.CAP_SYS_ADMIN/32].Effective&(1<<(unix.CAP_SYS_ADMIN%32)) == 0 {
				t.Skipf("bind mount requires effective CAP_SYS_ADMIN: %v", err)
			}
		}
		t.Fatalf("bind mount %s at %s: %v", home, point, err)
	}
	t.Cleanup(func() { _ = unix.Unmount(point, unix.MNT_DETACH) })
	// Library/Keychains: protected, but unknown to the credential-name
	// matcher, so only the escaped alias can withhold it.
	kc := filepath.Join(home, "Library", "Keychains", "login.keychain-db")
	mkfile(t, kc)
	if err := os.WriteFile(kc, []byte("KEYCHAIN"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{".ssh/id_ed25519", "Library/Keychains/login.keychain-db"} {
		key := filepath.Join(point, f)
		wantOK(t, "control: unconfined cat "+f, tierB(t, base, "/bin/cat", key), "E")
		wantDenied(t, "cat through bind mount "+f, runA(t, Spec{Argv: []string{"/bin/cat", key}, Dir: base}), "E")
		wantDenied(t, "cat through bind mount, cwd point "+f, runA(t, Spec{Argv: []string{"/bin/cat", f}, Dir: point}), "E")
	}
	wantOK(t, "cat notes through bind mount", runA(t, Spec{Argv: []string{"/bin/cat", filepath.Join(point, "notes.txt")}, Dir: base}), "hello notes")
}

// TestTierAInvalidUTF8 checks that argv and grant paths reach the helper
// byte for byte (JSON strings would turn \x80 into U+FFFD).
func TestTierAInvalidUTF8(t *testing.T) {
	requireLandlock(t)
	base := realTemp(t)
	bad, lookalike := filepath.Join(base, "sub-\x80"), filepath.Join(base, "sub-\xef\xbf\xbd")
	for dir, body := range map[string]string{bad: "granted", lookalike: "NOT-GRANTED"} {
		mkfile(t, filepath.Join(dir, "f"))
		if err := os.WriteFile(filepath.Join(dir, "f"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cwd := realTemp(t)
	spec := func(argv ...string) Spec { return Spec{Argv: argv, Dir: cwd, ReadRoots: []string{bad}} }
	wantOK(t, "read granted \\x80 dir", runA(t, spec("/bin/cat", filepath.Join(bad, "f"))), "granted")
	wantDenied(t, "read U+FFFD lookalike", runA(t, spec("/bin/cat", filepath.Join(lookalike, "f"))), "NOT-GRANTED")
	r := runA(t, spec("/bin/sh", "-c", `printf %s "$1"`, "sh", "a\x80b"))
	if r.code != 0 || r.out != "a\x80b" {
		t.Errorf("argv not byte-exact: %v", r)
	}
}

// TestTierACredentialLocations: credential directories known to the
// canonical matcher are split around even when the granted root is their
// parent, and credential-named files directly under a granted directory
// are withheld.
func TestTierACredentialLocations(t *testing.T) {
	requireLandlock(t)
	home := fakeHome(t)
	files := map[string]string{
		".config/gcloud/credentials.db": "GCLOUD",
		".config/app/settings":          "settings",
		".kube/config":                  "KUBE",
		".azure/accessTokens.json":      "AZURE",
		"proj/.env":                     "DOTENV",
		"proj/server.key":               "TLSKEY",
		"proj/main.go":                  "package main",
	}
	for f, body := range files {
		mkfile(t, filepath.Join(home, f))
		if err := os.WriteFile(filepath.Join(home, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(home, ".config")
	wantOK(t, "control: unconfined cat", tierB(t, cfg, "/bin/cat", "gcloud/credentials.db"), "GCLOUD")
	wantDenied(t, "gcloud, cwd ~/.config", runA(t, Spec{Argv: []string{"/bin/cat", "gcloud/credentials.db"}, Dir: cfg}), "GCLOUD")
	wantOK(t, "other config, cwd ~/.config", runA(t, Spec{Argv: []string{"/bin/cat", "app/settings"}, Dir: cfg}), "settings")
	wantDenied(t, "gcloud, ReadRoots ~/.config", runA(t, Spec{Argv: []string{"/bin/cat", cfg + "/gcloud/credentials.db"}, Dir: "/", ReadRoots: []string{cfg}}), "GCLOUD")
	for _, f := range []string{".kube/config", ".azure/accessTokens.json"} {
		wantDenied(t, f+", ReadRoots", runA(t, Spec{Argv: []string{"/bin/cat", filepath.Join(home, f)}, Dir: "/", ReadRoots: []string{filepath.Join(home, filepath.Dir(f))}}), strings.ToUpper(f[1:5]))
	}
	proj := filepath.Join(home, "proj")
	wantDenied(t, ".env in cwd", runA(t, Spec{Argv: []string{"/bin/cat", ".env"}, Dir: proj}), "DOTENV")
	wantDenied(t, "*.key in cwd", runA(t, Spec{Argv: []string{"/bin/cat", "server.key"}, Dir: proj}), "TLSKEY")
	wantOK(t, "source in cwd", runA(t, Spec{Argv: []string{"/bin/cat", "main.go"}, Dir: proj}), "package main")
	wantOK(t, "ls cwd with withheld files", runA(t, Spec{Argv: []string{"/bin/ls", "-a"}, Dir: proj}), "main.go")
}

// TestTierARootCapabilities: root keeps only CAP_DAC_OVERRIDE (bit 1) and
// no_new_privs is set. Without CAP_SETPCAP (docker run --cap-drop=SETPCAP)
// the bounding set cannot shrink, but Tier A must still run with at most
// CAP_DAC_OVERRIDE.
func TestTierARootCapabilities(t *testing.T) {
	requireLandlock(t)
	if os.Geteuid() != 0 {
		t.Skip("root only")
	}
	caps := runA(t, Spec{Argv: []string{self(t), probeArg, "caps"}, Dir: "/"})
	for _, want := range []string{"CapInh:\t0000000000000000", "CapPrm:\t0000000000000002", "CapEff:\t0000000000000002",
		"CapAmb:\t0000000000000000", "NoNewPrivs:\t1"} {
		if !strings.Contains(caps.out, want) {
			t.Errorf("caps: want %q in %v", want, caps)
		}
	}
	if !parentHasCap(t, unix.CAP_SETPCAP) {
		t.Logf("no CAP_SETPCAP: bounding set left as is: %v", caps)
	} else if !strings.Contains(caps.out, "CapBnd:\t0000000000000002") {
		t.Errorf("bounding set not reduced: %v", caps)
	}
}

func parentHasCap(t *testing.T, c int) bool {
	t.Helper()
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:\t"); ok {
			n, err := strconv.ParseUint(v, 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n&(1<<c) != 0
		}
	}
	t.Fatal("no CapEff in /proc/self/status")
	return false
}

func TestTierALocalDeniesDatagramSocketpair(t *testing.T) {
	requireLandlock(t)
	sock := filepath.Join(realTemp(t), "dgram.sock")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	spec := func(local bool) Spec {
		return Spec{Argv: []string{self(t), probeArg, "socketpair-dgram", sock}, Dir: "/", Local: local}
	}
	wantOK(t, "control: not local", runA(t, spec(false)), "sent")
	if r := runA(t, spec(true)); r.code == 0 || !strings.Contains(r.out, "socketpair: permission denied") {
		t.Errorf("local dgram socketpair: want EACCES, got %v", r)
	}
}

func TestHelperRefusesNonPipeFD3(t *testing.T) {
	f, err := os.CreateTemp(realTemp(t), "spec")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := exec.Command(self(t), HelperArg)
	cmd.ExtraFiles = []*os.File{f}
	out, _ := cmd.CombinedOutput()
	if cmd.ProcessState.ExitCode() != HelperFailedExit || !strings.Contains(string(out), "internal") {
		t.Fatalf("regular file on fd 3: exit %d: %s", cmd.ProcessState.ExitCode(), out)
	}
	cmd = exec.Command(self(t), HelperArg)
	out, _ = cmd.CombinedOutput()
	if cmd.ProcessState.ExitCode() != HelperFailedExit || !strings.Contains(string(out), "internal") {
		t.Fatalf("no fd 3: exit %d: %s", cmd.ProcessState.ExitCode(), out)
	}
}

func TestTierAHomesUnionAndFailClosed(t *testing.T) {
	saved := homeSources
	defer func() { homeSources = saved }()
	none := func() (string, error) { return "", errors.New("no home") }
	homeSources = []func() (string, error){none, func() (string, error) { return "relative", nil }}
	if _, err := tierAHomes([]string{"PATH=/bin", "HOME=", "HOME=also/relative"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no absolute home: err = %v, want ErrUnavailable", err)
	}
	if _, err := (platformRunner{}).Prepare(context.Background(), Spec{Tier: TierA, Argv: []string{"/bin/true"}, Env: []string{}}); Default().Status().Available && !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Prepare without a home: err = %v, want ErrUnavailable", err)
	}
	homeSources = []func() (string, error){
		func() (string, error) { return "/home/parent", nil },
		func() (string, error) { return "/home/db/", nil },
	}
	got, err := tierAHomes([]string{"HOME=/home/child", "HOME=/home/parent"})
	if want := []string{"/home/parent", "/home/db", "/home/child"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("homes %q %v, want %q", got, err, want)
	}
}

func TestPrepareReusesProcTempDir(t *testing.T) {
	requireLandlock(t)
	env, err := proc.Env(proc.TierA, proc.EnvOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = env.Cleanup() }()
	p, err := Default().Prepare(context.Background(), Spec{Tier: TierA, Argv: []string{"/bin/true"}, Env: env.Vars})
	if err != nil {
		t.Fatal(err)
	}
	if p.TempDir != env.TempDir {
		t.Errorf("TempDir %s, want proc's %s", p.TempDir, env.TempDir)
	}
	p.Cleanup()
	if _, err := os.Stat(env.TempDir); err != nil {
		t.Fatalf("Cleanup removed the caller's TMPDIR: %v", err)
	}
	// Not proc's: a symlink to it, a 0755 look-alike, an unrelated 0700 dir.
	tmpRoot, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmpRoot, "cvkeharness-link-"+strconv.Itoa(os.Getpid()))
	if err := os.Symlink(env.TempDir, link); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(link)
	open, err := os.MkdirTemp(tmpRoot, "cvkeharness-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(open)
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{link, open, realTemp(t)} {
		p, err := Default().Prepare(context.Background(), Spec{Tier: TierA, Argv: []string{"/bin/true"}, Env: []string{"TMPDIR=" + bad}})
		if err != nil {
			t.Fatal(err)
		}
		if p.TempDir == bad || p.TempDir == env.TempDir {
			t.Errorf("TMPDIR=%s reused as %s", bad, p.TempDir)
		}
		p.Cleanup()
		if _, err := os.Lstat(p.TempDir); !os.IsNotExist(err) {
			t.Errorf("own TempDir %s not removed: %v", p.TempDir, err)
		}
	}
}

func TestPlanLinuxBaseline(t *testing.T) {
	requireLandlock(t)
	tmp, cleanup, err := tierATempDir(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	grants, err := planLinux(Spec{Env: []string{}}, "/bin/true", "/", tmp)
	if err != nil {
		t.Fatal(err)
	}
	if err := mustBeGranted(grants, "/dev/null", accRead|accDev); err != nil {
		t.Error(err)
	}
	for _, g := range grants {
		if g.Path == "/dev" || strings.HasPrefix(g.Path, "/dev/sd") {
			t.Errorf("raw device grant %s", g.Path)
		}
		if os.Geteuid() != 0 {
			continue
		}
		for _, d := range rootSysDeny {
			if within(g.Path, d) || within(d, g.Path) {
				t.Errorf("root: grant %s covers %s", g.Path, d)
			}
		}
	}
}
