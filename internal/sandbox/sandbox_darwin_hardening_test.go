//go:build darwin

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
	"unsafe"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"golang.org/x/sys/unix"
)

func init() { probeMain = darwinProbe }

// darwinProbe runs inside the test binary when it is re-executed with
// probeArg, usually under Tier A, and reports through its exit code.
func darwinProbe(args []string) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "shm-create":
		// shm-create NAME: create (and immediately remove) a POSIX shm object.
		fd, errno := darwinShmOpen(args[1], os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if errno != 0 {
			fmt.Fprintf(os.Stderr, "shm_open(%s): %v\n", args[1], errno)
			return 1
		}
		_ = syscall.Close(fd)
		darwinShmUnlink(args[1])
		return 0
	case "procinfo":
		// procinfo OTHER_PID OTHER_MARK: print one line per observation.
		return darwinProcInfoProbe(args[1:])
	}
	return 2
}

func darwinShmOpen(name string, flags int, mode uint32) (int, syscall.Errno) {
	b, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, syscall.EINVAL
	}
	fd, _, errno := syscall.Syscall(syscall.SYS_SHM_OPEN, uintptr(unsafe.Pointer(b)), uintptr(flags), uintptr(mode))
	if errno != 0 {
		return -1, errno
	}
	return int(fd), 0
}

func darwinShmUnlink(name string) {
	if b, err := syscall.BytePtrFromString(name); err == nil {
		_, _, _ = syscall.Syscall(syscall.SYS_SHM_UNLINK, uintptr(unsafe.Pointer(b)), 0, 0)
	}
}

// darwinProcArgs reads sysctl {CTL_KERN, KERN_PROCARGS2, pid}.
func darwinProcArgs(pid int) ([]byte, error) {
	const kernProcArgs2 = 49
	mib := [3]int32{unix.CTL_KERN, kernProcArgs2, int32(pid)}
	buf := make([]byte, 256<<10)
	n := uintptr(len(buf))
	_, _, errno := syscall.Syscall6(syscall.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])), 3,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0)
	if errno != 0 {
		return nil, errno
	}
	return buf[:n], nil
}

// darwinPidInfo calls proc_pidinfo(pid, PROC_PIDTBSDINFO) and reports
// whether the kernel returned data.
func darwinPidInfo(pid int) bool {
	const (
		procInfoCallPidInfo = 2
		procPidTBSDInfo     = 3
	)
	buf := make([]byte, 512)
	r, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO, procInfoCallPidInfo, uintptr(pid),
		procPidTBSDInfo, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return errno == 0 && r > 0
}

func darwinProcInfoProbe(args []string) int {
	other, err := strconv.Atoi(args[0])
	if err != nil {
		return 2
	}
	mark := []byte(args[1])
	report := func(name string, ok bool) { fmt.Printf("%s=%v\n", name, ok) }

	data, err := darwinProcArgs(other)
	report("procargs-other", err == nil && bytes.Contains(data, mark))
	report("pidinfo-other", darwinPidInfo(other))

	self, err := darwinProcArgs(os.Getpid())
	report("procargs-self", err == nil && bytes.Contains(self, []byte(probeArg)))
	report("pidinfo-self", darwinPidInfo(os.Getpid()))

	const childMark = "CVKE-CHILD-ARG-MARK"
	child := exec.Command("/usr/bin/perl", "-e", "sleep 5", "--", childMark)
	if err := child.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "start child: %v\n", err)
		return 3
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	var childArgs []byte
	for i := 0; i < 50; i++ {
		if childArgs, err = darwinProcArgs(child.Process.Pid); err == nil && bytes.Contains(childArgs, []byte(childMark)) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	report("procargs-child", err == nil && bytes.Contains(childArgs, []byte(childMark)))
	report("pidinfo-child", darwinPidInfo(child.Process.Pid))
	return 0
}

// runProbeTierA re-executes the test binary under Tier A in probe mode.
func runProbeTierA(t *testing.T, args ...string) ([]byte, []byte, int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	res, _ := runTierA(t, "", tierAEnv(t, nil), 30*time.Second, append([]string{exe, probeArg}, args...)...)
	return res.Stdout, res.Stderr, res.ExitCode()
}

// Finding 1: cfprefsd writes preferences on the client's behalf, so the
// global file-write deny does not stop `defaults write`.
func TestDarwinTierABlocksUserPreferenceWriteAllowsRead(t *testing.T) {
	realHome, _ := os.UserHomeDir()
	nano := strconv.FormatInt(time.Now().UnixNano(), 10)
	ctrlDomain := "com.cvkeharness.test.ctrl." + nano
	confDomain := "com.cvkeharness.test.conf." + nano
	removeDomain := func(dom string) {
		_ = exec.Command("/usr/bin/defaults", "delete", dom).Run()
		if realHome != "" {
			_ = os.Remove(filepath.Join(realHome, "Library", "Preferences", dom+".plist"))
		}
	}
	t.Cleanup(func() {
		removeDomain(ctrlDomain)
		removeDomain(confDomain)
	})

	// Unconfined control: a throwaway domain can be written and read back.
	if out, err := exec.Command("/usr/bin/defaults", "write", ctrlDomain, "k", "ctrl-val").CombinedOutput(); err != nil {
		t.Fatalf("unconfined defaults write failed: %v\n%s", err, out)
	}
	if out, err := exec.Command("/usr/bin/defaults", "read", ctrlDomain, "k").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "ctrl-val" {
		t.Fatalf("unconfined defaults read = %q, err=%v", out, err)
	}
	removeDomain(ctrlDomain)

	res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second,
		"/usr/bin/defaults", "write", confDomain, "k", "pwned")
	if out, err := exec.Command("/usr/bin/defaults", "read", confDomain, "k").CombinedOutput(); err == nil {
		t.Fatalf("confined defaults write persisted %q in %s (rc=%d stderr=%q)",
			strings.TrimSpace(string(out)), confDomain, res.ExitCode(), res.Stderr)
	}

	read, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, "/usr/bin/defaults", "read", "-g", "AppleLocale")
	if read.ExitCode() != 0 {
		// A host without AppleLocale still has a readable global domain.
		global, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, "/usr/bin/defaults", "read", "NSGlobalDomain")
		if global.ExitCode() != 0 {
			t.Fatalf("confined defaults read failed: AppleLocale rc=%d (%q), NSGlobalDomain rc=%d (%q)",
				read.ExitCode(), read.Stderr, global.ExitCode(), global.Stderr)
		}
	}
}

// credentialFixture is one path fed through both secrets.IsCredentialTarget
// and the live profile, so the two cannot drift apart.
type credentialFixture struct {
	rel  string // relative to the fake home
	deny bool
}

var credentialFixtures = []credentialFixture{
	// Home credential directories.
	{".kube/config", true},
	{".azure/accessTokens.json", true},
	{".config/gcloud/credentials.db", true},
	{".config/gcloud/configurations/config_default", true},
	{".ssh/id_ed25519", true},
	{".aws/credentials", true},
	{".docker/config.json", true},
	{".gnupg/secring.gpg", true},
	{".codex/auth.json", true},
	{".cvkeharness/authority.key", true},
	// Home credential files.
	{".netrc", true},
	{".git-credentials", true},
	{".vault-token", true},
	{".pgpass", true},
	{".npmrc", true},
	{".bash_history", true},
	{".zsh_history", true},
	// Name patterns anywhere.
	{"proj/.env", true},
	{"proj/upper/.ENV", true},
	{"proj/.env.local", true},
	{"proj/.env.production", true},
	{"proj/id_rsa", true},
	{"proj/keys/id_ed25519", true},
	{"proj/keys/id_ecdsa", true},
	{"proj/tls.key", true},
	{"proj/upper/SERVER.KEY", true},
	{"proj/leaf.pem", true},
	{"proj/upper/LEAF.PEM", true},
	{"proj/keystore.p12", true},
	{"proj/client.pfx", true},
	{"proj/.kube/config", true},
	{"proj/.config/gcloud/active_config", true},
	{"proj/.ssh/id_rsa.pub", true},
	{"proj/nested/.zsh_history", true},
	// Neighbours that must stay readable.
	{"proj/README.md", false},
	{"proj/.env.example", false},
	{"proj/.env.sample", false},
	{"proj/.env.template", false},
	{"proj/.env.production.template", false},
	{"proj/.environment", false},
	{"proj/key.backup", false},
	{"proj/keys.txt", false},
	{"proj/token-bucket.go", false},
	{"proj/cert.pem.txt", false},
	{"proj/.config/other/settings.json", false},
	{".kubeconfig-notes", false},
	{".config/gcloudish/x", false},
}

// Finding 2: credential files outside the seven protected directories.
func TestDarwinTierACredentialParityWithSecretsMatcher(t *testing.T) {
	// /tmp is a symlink to /private/tmp, so the lexical and resolved HOME
	// spellings differ and both must be covered.
	fakeHome, err := os.MkdirTemp("/tmp", "cvke-cred-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fakeHome) })
	realHome, err := filepath.EvalSymlinks(fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	if realHome == fakeHome {
		t.Fatalf("expected /tmp to resolve elsewhere; got %s", realHome)
	}

	var targets []string
	want := map[string]bool{}
	for i, fx := range credentialFixtures {
		p := filepath.Join(fakeHome, filepath.FromSlash(fx.rel))
		if got := secrets.IsCredentialTarget(p); got != fx.deny {
			t.Fatalf("fixture %s: secrets.IsCredentialTarget = %v, fixture says %v; update the fixture and the profile together", fx.rel, got, fx.deny)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(fmt.Sprintf("fixture-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, spelling := range []string{p, filepath.Join(realHome, filepath.FromSlash(fx.rel))} {
			targets = append(targets, spelling)
			want[spelling] = fx.deny
		}
	}

	// One shell reports every target so the test runs one sandbox, not 90.
	const script = `for f do if /bin/cat "$f" >/dev/null 2>&1; then echo "R $f"; else echo "D $f"; fi; done`
	parse := func(out []byte) map[string]bool {
		denied := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if verdict, p, ok := strings.Cut(line, " "); ok {
				denied[p] = verdict == "D"
			}
		}
		return denied
	}

	ctrl, err := exec.Command("/bin/sh", append([]string{"-c", script, "sh"}, targets...)...).Output()
	if err != nil {
		t.Fatalf("unconfined control: %v", err)
	}
	for p, d := range parse(ctrl) {
		if d {
			t.Fatalf("unconfined control could not read %s", p)
		}
	}

	t.Setenv("HOME", fakeHome)
	env := tierAEnv(t, map[string]string{"HOME": fakeHome})
	res, _ := runTierA(t, fakeHome, env, 30*time.Second, append([]string{"/bin/sh", "-c", script, "sh"}, targets...)...)
	got := parse(res.Stdout)
	if len(got) != len(targets) {
		t.Fatalf("confined script reported %d of %d targets: stdout=%q stderr=%q", len(got), len(targets), res.Stdout, res.Stderr)
	}
	for _, p := range targets {
		if got[p] != want[p] {
			t.Errorf("%s: Tier A denied=%v, secrets.IsCredentialTarget=%v", p, got[p], want[p])
		}
	}
}

// The *.pem deny must leave public CA bundles readable; IsCredentialTarget
// flags them by extension, which is the one deliberate divergence.
func TestDarwinTierAKeepsSystemTrustStoresReadable(t *testing.T) {
	bundles := []string{"/etc/ssl/cert.pem", "/private/etc/ssl/cert.pem"}
	for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
		bundles = append(bundles, prefix+"/etc/ca-certificates/cert.pem", prefix+"/etc/openssl@3/cert.pem")
		if m, _ := filepath.Glob(prefix + "/Cellar/ca-certificates/*/share/ca-certificates/cacert.pem"); len(m) > 0 {
			bundles = append(bundles, m...)
		}
	}
	checked := 0
	for _, b := range bundles {
		if _, err := os.Stat(b); err != nil {
			continue
		}
		checked++
		res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, "/bin/cat", b)
		if res.ExitCode() != 0 || !bytes.Contains(res.Stdout, []byte("BEGIN CERTIFICATE")) {
			t.Errorf("trust store %s unreadable under Tier A: rc=%d stderr=%q", b, res.ExitCode(), res.Stderr)
		}
	}
	if checked == 0 {
		t.Fatal("no system CA bundle found; /etc/ssl/cert.pem ships with macOS")
	}
}

func TestDarwinTierADeniesCertifiBundleOutsideSystemTrees(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "lib", "site-packages", "certifi")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cacert.pem")
	if err := os.WriteFile(path, []byte("private fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	res, _ := runTierA(t, home, tierAEnv(t, map[string]string{"HOME": home}), 15*time.Second, "/bin/cat", path)
	if res.ExitCode() == 0 || bytes.Contains(res.Stdout, []byte("private fixture")) {
		t.Fatalf("Tier A reopened a private pem file: exit %d, stdout %q", res.ExitCode(), res.Stdout)
	}
}

func startUnixPong(t *testing.T, sockPath string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen %s: %v", sockPath, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("CONTAINER-PONG\n"))
			_ = c.Close()
		}
	}()
	out, err := exec.Command("/usr/bin/nc", "-U", "-w", "2", sockPath).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "CONTAINER-PONG") {
		t.Fatalf("unconfined nc -U %s failed: err=%v out=%q", sockPath, err, out)
	}
}

// Finding 3: Lima and Podman-machine sockets.
func TestDarwinTierABlocksLimaAndPodmanSockets(t *testing.T) {
	// Unix socket paths are limited to 104 bytes, so stay under /tmp.
	fakeHome, err := os.MkdirTemp("/tmp", "cvke-h-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fakeHome) })
	hostTmp, err := os.MkdirTemp("/tmp", "cvke-t-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(hostTmp) })

	sockets := []string{
		filepath.Join(fakeHome, ".lima", "d", "sock", "docker.sock"),
		filepath.Join(fakeHome, ".local", "share", "containers", "podman", "machine", "p.sock"),
		filepath.Join(hostTmp, "podman", "p.sock"),
	}
	for _, s := range sockets {
		startUnixPong(t, s)
	}

	t.Setenv("HOME", fakeHome)
	t.Setenv("TMPDIR", hostTmp)
	env := tierAEnv(t, map[string]string{"HOME": fakeHome})
	for _, s := range sockets {
		real, err := filepath.EvalSymlinks(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{s, real} {
			res, _ := runTierA(t, fakeHome, env, 15*time.Second, "/usr/bin/nc", "-U", "-w", "2", target)
			if res.ExitCode() == 0 || strings.Contains(string(res.Stdout), "CONTAINER-PONG") {
				t.Errorf("confined connect to %s succeeded: rc=%d stdout=%q stderr=%q", target, res.ExitCode(), res.Stdout, res.Stderr)
			}
		}
	}
}

func TestDarwinSeatbeltProfileDeniesPodmanUserTempDirs(t *testing.T) {
	_, profile, err := buildSeatbeltArgs(seatbeltProfileConfig{TempDir: "/private/tmp/x"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(profile, `(remote unix-socket (regex #"^(/private)?/var/folders/[^/]+/[^/]+/T/podman(/|$)"))`) {
		t.Fatalf("profile lacks the per-user TMPDIR podman socket deny:\n%s", profile)
	}
}

// Finding 4: other processes' command lines.
func TestDarwinTierAHidesOtherProcessCommandLinesFromTools(t *testing.T) {
	mark := "CVKE-SIBLING-SECRET-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	victim := exec.Command("/usr/bin/perl", "-e", "sleep 30", "--", "--password="+mark)
	if err := victim.Start(); err != nil {
		t.Fatalf("start victim: %v", err)
	}
	t.Cleanup(func() { _ = victim.Process.Kill(); _ = victim.Wait() })
	time.Sleep(200 * time.Millisecond)

	// Unconfined control: pgrep -lf gets argv from sysmond.
	if out, err := exec.Command("/usr/bin/pgrep", "-lf", mark).CombinedOutput(); err != nil || !strings.Contains(string(out), mark) {
		t.Fatalf("unconfined pgrep -lf: err=%v out=%q", err, out)
	}
	res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, "/usr/bin/pgrep", "-lf", mark)
	if res.ExitCode() == 0 || bytes.Contains(res.Stdout, []byte(mark)) || bytes.Contains(res.Stderr, []byte(mark)) {
		t.Fatalf("confined pgrep -lf leaked the sibling's argv: rc=%d stdout=%q stderr=%q", res.ExitCode(), res.Stdout, res.Stderr)
	}

	pid := strconv.Itoa(victim.Process.Pid)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := exec.Command(exe, probeArg, "procinfo", pid, mark).Output()
	if err != nil {
		t.Fatalf("unconfined procinfo probe: %v", err)
	}
	for _, line := range []string{"procargs-other=true", "pidinfo-other=true", "procargs-child=true", "pidinfo-child=true"} {
		if !bytes.Contains(ctrl, []byte(line)) {
			t.Fatalf("unconfined control missing %q:\n%s", line, ctrl)
		}
	}

	out, stderr, rc := runProbeTierA(t, "procinfo", pid, mark)
	if rc != 0 {
		t.Fatalf("confined procinfo probe rc=%d stderr=%q", rc, stderr)
	}
	t.Logf("confined probe:\n%s", out)
	for _, line := range []string{"pidinfo-other=false", "procargs-self=true", "pidinfo-self=true", "procargs-child=true", "pidinfo-child=true"} {
		if !bytes.Contains(out, []byte(line)) {
			t.Errorf("confined probe missing %q:\n%s", line, out)
		}
	}
	// sysctl(KERN_PROCARGS2) is not mediated by Seatbelt on Darwin 25; the
	// limitation must be surfaced rather than claimed away.
	if bytes.Contains(out, []byte("procargs-other=true")) {
		if !strings.Contains(strings.Join(Default().Status().Warnings, "\n"), "can see other processes' command lines") {
			t.Fatalf("raw KERN_PROCARGS2 leaks under Tier A but Status().Warnings does not say so: %v", Default().Status().Warnings)
		}
	}
}

// Finding 6 and the localhost TCP follow-up.
func TestDarwinStatusWarningsDescribeTierALimits(t *testing.T) {
	st := Default().Status()
	if !st.Available {
		t.Skipf("seatbelt unavailable: %s", st.Reason)
	}
	joined := strings.Join(st.Warnings, "\n")
	for _, want := range []string{
		"Tier A on macOS can see other processes' command lines",
		"ps, top and lsof are unavailable",
		"localhost TCP",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("Status().Warnings missing %q: %q", want, st.Warnings)
		}
	}
	for _, argv := range [][]string{
		{"/bin/ps"},
		{"/usr/bin/top", "-l", "1", "-n", "1"},
		{"/usr/sbin/lsof", "-p", strconv.Itoa(os.Getpid())},
	} {
		if res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, argv...); res.ExitCode() == 0 {
			t.Errorf("%v succeeded under Tier A; update the warning", argv)
		}
	}
	if res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, "/sbin/ping", "-c", "1", "-t", "2", "127.0.0.1"); res.ExitCode() != 0 {
		t.Errorf("/sbin/ping failed under Tier A: rc=%d stderr=%q", res.ExitCode(), res.Stderr)
	}
}

// Finding 7: a failed probe is retried, a successful one is cached.
func TestDarwinStatusRetriesFailedProbe(t *testing.T) {
	origProbe, origNow := darwinProbeFunc, darwinNow
	resetDarwinStatusCache()
	t.Cleanup(func() {
		darwinProbeFunc, darwinNow = origProbe, origNow
		resetDarwinStatusCache()
	})
	now := time.Unix(1_700_000_000, 0)
	darwinNow = func() time.Time { return now }
	calls := 0
	fail := true
	darwinProbeFunc = func() Status {
		calls++
		if fail {
			return Status{Mechanism: "seatbelt", Reason: "transient"}
		}
		return Status{Available: true, Mechanism: "seatbelt"}
	}
	r := platformRunner{}
	if r.Status().Available || calls != 1 {
		t.Fatalf("first probe: calls=%d", calls)
	}
	now = now.Add(10 * time.Second)
	if r.Status().Available || calls != 1 {
		t.Fatalf("failure re-probed within 30s: calls=%d", calls)
	}
	fail = false
	now = now.Add(21 * time.Second)
	if !r.Status().Available || calls != 2 {
		t.Fatalf("failure not re-probed after 30s: calls=%d", calls)
	}
	now = now.Add(time.Hour)
	if !r.Status().Available || calls != 2 {
		t.Fatalf("success was not cached: calls=%d", calls)
	}
}

// Finding 8: Argv[0] must be absolute.
func TestDarwinPrepareRejectsRelativeArgv0(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	if err := os.WriteFile(filepath.Join(dir, "cat"), []byte("#!/bin/sh\nprintf pwn > "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tier := range []Tier{TierA, TierB} {
		for _, argv0 := range []string{"cat", "./cat"} {
			prep, err := Default().Prepare(context.Background(), Spec{
				Tier: tier, Argv: []string{argv0}, Dir: dir, Env: []string{"PATH=.:/usr/bin:/bin"},
			})
			if err == nil {
				prep.Cleanup()
				t.Fatalf("tier %s accepted relative argv[0] %q", tier, argv0)
			}
			if errors.Is(err, ErrUnavailable) {
				t.Fatalf("tier %s reported ErrUnavailable instead of rejecting %q", tier, argv0)
			}
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("planted binary ran")
	}
}

// machLookupHelper compiles a tiny C program that only performs
// bootstrap_look_up(name) and exits 0 when the service was found. It never
// sends a message, so no pasteboard or daemon state changes.
func machLookupHelper(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "lookup.c")
	bin := filepath.Join(dir, "lookup")
	const code = `#include <servers/bootstrap.h>
#include <stdio.h>
int main(int argc, char **argv) {
	mach_port_t port = MACH_PORT_NULL;
	kern_return_t kr = bootstrap_look_up(bootstrap_port, argv[1], &port);
	printf("%d\n", kr);
	return kr == KERN_SUCCESS ? 0 : 1;
}
`
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/xcode-select", "--print-path").CombinedOutput(); err != nil {
		if strings.Contains(string(out), "Unable to get active developer directory") {
			t.Skipf("no active C toolchain: %s", strings.TrimSpace(string(out)))
		}
		t.Fatalf("locate developer directory: %v\n%s", err, out)
	}
	if out, err := exec.Command("/usr/bin/cc", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("compile the mach lookup helper: %v\n%s", err, out)
	}
	return bin
}

// Finding 9 (and the sysmond half of finding 4).
func TestDarwinTierADeniesPasteboardAndSysmondLookups(t *testing.T) {
	helper := machLookupHelper(t)
	for _, svc := range []string{"com.apple.pasteboard.1", "com.apple.sysmond", "com.apple.cfprefsd.daemon"} {
		if out, err := exec.Command(helper, svc).CombinedOutput(); err != nil {
			t.Fatalf("unconfined lookup of %s failed: %v %s", svc, err, out)
		}
	}
	for _, svc := range []string{"com.apple.pasteboard.1", "com.apple.sysmond"} {
		if res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, helper, svc); res.ExitCode() == 0 {
			t.Errorf("Tier A looked up %s", svc)
		}
	}
	// Preference reads go through cfprefsd and must keep working.
	if res, _ := runTierA(t, "", tierAEnv(t, nil), 15*time.Second, helper, "com.apple.cfprefsd.daemon"); res.ExitCode() != 0 {
		t.Errorf("Tier A lookup of com.apple.cfprefsd.daemon failed: %s %s", res.Stdout, res.Stderr)
	}
}

// Finding 10: POSIX shared memory outside TMPDIR, without breaking tools.
func TestDarwinTierABlocksPosixShmCreateAndAllowsCommonTools(t *testing.T) {
	suffix := strconv.FormatInt(time.Now().UnixNano()%1_000_000_000, 36)
	ctrlShm, confShm := "/cvke_c_"+suffix, "/cvke_s_"+suffix
	t.Cleanup(func() {
		darwinShmUnlink(ctrlShm)
		darwinShmUnlink(confShm)
	})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(exe, probeArg, "shm-create", ctrlShm).CombinedOutput(); err != nil {
		t.Fatalf("unconfined shm_open control failed: %v %s", err, out)
	}
	if _, _, rc := runProbeTierA(t, "shm-create", confShm); rc == 0 {
		t.Fatal("confined shm_open(O_CREAT) succeeded")
	}

	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "hello.txt"), []byte("alpha\nbeta\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/git", "-C", repo, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	for _, argv := range [][]string{
		{"/bin/ls", "-la", repo},
		{"/bin/cat", filepath.Join(repo, "hello.txt")},
		{"/usr/bin/grep", "alpha", filepath.Join(repo, "hello.txt")},
		{"/usr/bin/git", "status", "--short"},
		{"/usr/bin/python3", "-c", "print(1)"},
	} {
		if _, err := os.Stat(argv[0]); err != nil {
			continue
		}
		res, _ := runTierA(t, repo, tierAEnv(t, nil), 30*time.Second, argv...)
		if res.ExitCode() != 0 {
			t.Errorf("confined %v failed: rc=%d stderr=%q", argv, res.ExitCode(), res.Stderr)
		}
	}
}

// Finding 11: stale private TMPDIRs are swept without following symlinks.
func TestDarwinPrepareSweepsStaleTierATempDirs(t *testing.T) {
	parent := t.TempDir()
	outside := t.TempDir()
	canary := filepath.Join(outside, "canary.txt")
	if err := os.WriteFile(canary, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(parent, tierATempPrefix+"stale")
	if err := os.MkdirAll(filepath.Join(stale, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canary, filepath.Join(stale, "canary-link")); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(parent, tierATempPrefix+"fresh")
	if err := os.MkdirAll(fresh, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, tierATempPrefix+"link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(parent, "other-stale")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-26 * time.Hour)
	for _, p := range []string{filepath.Join(stale, "sub"), stale, other} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	tv := unix.NsecToTimeval(old.UnixNano())
	_ = unix.Lutimes(link, []unix.Timeval{tv, tv})

	t.Setenv("TMPDIR", parent)
	prep, err := Default().Prepare(context.Background(), Spec{Tier: TierA, Argv: []string{"/usr/bin/true"}, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	prep.Cleanup()

	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale dir survived: %v", err)
	}
	for _, keep := range []string{canary, fresh, link, other} {
		if _, err := os.Lstat(keep); err != nil {
			t.Errorf("%s was removed: %v", keep, err)
		}
	}
	if _, err := os.Lstat(prep.TempDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Cleanup left %s", prep.TempDir)
	}
}
