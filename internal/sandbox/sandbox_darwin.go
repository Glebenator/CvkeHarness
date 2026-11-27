//go:build darwin

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"golang.org/x/sys/unix"
)

const (
	// seatbeltBinary is the fixed absolute path to macOS sandbox-exec.
	// It is never resolved via PATH.
	seatbeltBinary = "/usr/bin/sandbox-exec"
	probeTimeout   = 5 * time.Second
	// probeRetryInterval bounds how often a failed probe is repeated; a
	// successful probe is cached for the life of the process.
	probeRetryInterval = 30 * time.Second

	// tierATempPrefix names every private per-invocation TMPDIR.
	tierATempPrefix = "cvkeharness-tier-a-"
	// staleTempAge is how old a leftover private TMPDIR (from a crashed or
	// killed run that never reached Cleanup) must be before Prepare removes it.
	staleTempAge = 24 * time.Hour
	// staleSweepInterval limits the sweep to once per parent directory.
	staleSweepInterval = time.Hour
)

// darwinTierAWarnings are the known limits of the Tier A profile, reported
// through Status().Warnings so doctor, the shell tool and the UI can say
// what confined commands can still do or cannot run.
var darwinTierAWarnings = []string{
	"Tier A on macOS can see other processes' command lines: Seatbelt does not mediate sysctl(KERN_PROCARGS2), so a confined program can read the arguments of other processes of the same user (pgrep and pkill are blocked because their sysmond lookup is denied)",
	"ps, top and lsof are unavailable in Tier A on macOS: setuid binaries cannot be executed and other processes' file and task information is denied",
	"Tier A on macOS can reach localhost TCP services when the command needs sockets: outbound TCP is not confined, so a container-engine API on 127.0.0.1:2375/2376 or any other unauthenticated local service is reachable",
}

// platformRunner implements Tier A confinement on macOS using Seatbelt
// (/usr/bin/sandbox-exec) and leaves Tier B unconfined for process hardening
// via internal/proc.
type platformRunner struct{}

var (
	darwinStatusMu sync.Mutex
	// darwinStatusOK is the cached successful probe, nil until one succeeds.
	darwinStatusOK *Status
	// darwinStatusFailed and darwinFailedAt hold the last failed probe.
	darwinStatusFailed Status
	darwinFailedAt     time.Time

	// darwinProbeFunc and darwinNow are replaced by tests.
	darwinProbeFunc = probeSeatbelt
	darwinNow       = time.Now
)

// Status probes Seatbelt once and caches a success for the life of the
// process. A failure (for example a probe that timed out under load) is
// cached for at most probeRetryInterval, so a transient problem does not
// leave Tier A refused until restart.
func (platformRunner) Status() Status {
	darwinStatusMu.Lock()
	defer darwinStatusMu.Unlock()
	if darwinStatusOK != nil {
		return cloneStatus(*darwinStatusOK)
	}
	now := darwinNow()
	if !darwinFailedAt.IsZero() && now.Sub(darwinFailedAt) < probeRetryInterval {
		return cloneStatus(darwinStatusFailed)
	}
	st := darwinProbeFunc()
	if st.Available {
		darwinStatusOK = &st
		darwinFailedAt = time.Time{}
	} else {
		darwinStatusFailed = st
		darwinFailedAt = now
	}
	return cloneStatus(st)
}

func resetDarwinStatusCache() {
	darwinStatusMu.Lock()
	defer darwinStatusMu.Unlock()
	darwinStatusOK = nil
	darwinStatusFailed = Status{}
	darwinFailedAt = time.Time{}
}

func cloneStatus(st Status) Status {
	st.Warnings = append([]string(nil), st.Warnings...)
	return st
}

func probeSeatbelt() Status {
	ver := darwinKernelVersion()
	fi, err := os.Stat(seatbeltBinary)
	if err != nil {
		return Status{
			Available: false,
			Mechanism: "seatbelt",
			Version:   ver,
			Reason:    fmt.Sprintf("%s is unavailable: %v", seatbeltBinary, err),
		}
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return Status{
			Available: false,
			Mechanism: "seatbelt",
			Version:   ver,
			Reason:    fmt.Sprintf("%s is not an executable file", seatbeltBinary),
		}
	}

	env, err := proc.Env(proc.TierA, proc.EnvOptions{})
	if err != nil {
		return Status{
			Available: false,
			Mechanism: "seatbelt",
			Version:   ver,
			Reason:    fmt.Sprintf("seatbelt probe env setup failed: %v", err),
		}
	}
	defer func() { _ = env.Cleanup() }()

	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, seatbeltBinary, "-p", "(version 1)\n(allow default)", "--", "/usr/bin/true")
	cmd.Env = env.Vars
	res, err := proc.Run(ctx, proc.Options{Tier: proc.TierA, Timeout: probeTimeout}, cmd)
	if err != nil {
		return Status{
			Available: false,
			Mechanism: "seatbelt",
			Version:   ver,
			Reason:    fmt.Sprintf("seatbelt probe failed to start: %v", err),
		}
	}
	if res.TimedOut {
		return Status{
			Available: false,
			Mechanism: "seatbelt",
			Version:   ver,
			Reason:    "seatbelt probe timed out",
		}
	}
	if res.ExitCode() != 0 {
		detail := strings.TrimSpace(string(res.Stderr))
		if detail != "" {
			return Status{
				Available: false,
				Mechanism: "seatbelt",
				Version:   ver,
				Reason:    fmt.Sprintf("seatbelt probe exited %d: %s", res.ExitCode(), detail),
			}
		}
		return Status{
			Available: false,
			Mechanism: "seatbelt",
			Version:   ver,
			Reason:    fmt.Sprintf("seatbelt probe exited %d", res.ExitCode()),
		}
	}

	return Status{
		Available: true,
		Mechanism: "seatbelt",
		Version:   ver,
		Warnings:  append([]string(nil), darwinTierAWarnings...),
	}
}

func darwinKernelVersion() string {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "darwin"
	}
	rel := unix.ByteSliceToString(uts.Release[:])
	if rel == "" {
		return "darwin"
	}
	return "darwin " + rel
}

func (r platformRunner) Prepare(ctx context.Context, spec Spec) (*Prepared, error) {
	if err := validateArgv(spec.Argv); err != nil {
		return nil, err
	}
	switch spec.Tier {
	case TierB:
		return prepareUnconfined(ctx, spec)
	case TierA:
		return r.prepareTierA(ctx, spec)
	default:
		return nil, errors.New("sandbox: unknown tier " + string(spec.Tier))
	}
}

// validateArgv enforces the Spec contract: Argv[0] is an absolute path
// already resolved against the trusted PATH. A bare or relative name would
// otherwise be looked up through the child's PATH, which may contain ".".
func validateArgv(argv []string) error {
	if len(argv) == 0 || argv[0] == "" {
		return errors.New("sandbox: empty argv")
	}
	if !filepath.IsAbs(argv[0]) {
		return fmt.Errorf("sandbox: argv[0] %q is not an absolute path", argv[0])
	}
	return nil
}

func (r platformRunner) prepareTierA(ctx context.Context, spec Spec) (*Prepared, error) {
	if !r.Status().Available {
		return nil, ErrUnavailable
	}

	hostTmp := osroot.TempDir()
	sweepStaleTierATempDirs(hostTmp)

	rawTmp, err := os.MkdirTemp(hostTmp, tierATempPrefix)
	if err != nil {
		return nil, fmt.Errorf("sandbox: create private TMPDIR: %w", err)
	}
	if err := os.Chmod(rawTmp, 0o700); err != nil {
		_ = os.RemoveAll(rawTmp)
		return nil, fmt.Errorf("sandbox: chmod private TMPDIR: %w", err)
	}
	realTmp, err := filepath.EvalSymlinks(rawTmp)
	if err != nil {
		realTmp = rawTmp
	}

	childEnv, err := buildTierAEnv(spec.Env, realTmp)
	if err != nil {
		_ = os.RemoveAll(rawTmp)
		return nil, err
	}

	// Podman machine publishes its API socket under the operator's TMPDIR,
	// which the child no longer sees, so collect it before replacing it.
	hostTemps := []string{hostTmp}
	for _, kv := range spec.Env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "TMPDIR" && filepath.IsAbs(v) {
			hostTemps = append(hostTemps, filepath.Clean(v))
		}
	}

	homes := collectHomes(childEnv)
	sbArgs, _, err := buildSeatbeltArgs(seatbeltProfileConfig{
		TempDir:        realTmp,
		TempDirLexical: rawTmp,
		Homes:          homes,
		HostTempDirs:   hostTemps,
		ReadRoots:      spec.ReadRoots,
		Local:          spec.Local,
		Loopback:       spec.Loopback,
	})
	if err != nil {
		_ = os.RemoveAll(rawTmp)
		return nil, err
	}

	sbArgs = append(sbArgs, spec.Argv...)
	cmd := exec.CommandContext(ctx, seatbeltBinary, sbArgs...)
	cmd.Dir = spec.Dir
	cmd.Env = childEnv

	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = os.RemoveAll(rawTmp)
		})
	}
	return &Prepared{
		Cmd:     cmd,
		TempDir: realTmp,
		Cleanup: cleanup,
	}, nil
}

var (
	sweepMu   sync.Mutex
	lastSweep = map[string]time.Time{}
)

// sweepStaleTierATempDirs removes private TMPDIRs left behind by runs that
// never reached Cleanup. It only touches real directories (never symlinks)
// named with tierATempPrefix, owned by this user and untouched for
// staleTempAge; os.RemoveAll unlinks symlinks inside them without following.
func sweepStaleTierATempDirs(parent string) {
	now := time.Now()
	sweepMu.Lock()
	if last, ok := lastSweep[parent]; ok && now.Sub(last) < staleSweepInterval {
		sweepMu.Unlock()
		return
	}
	lastSweep[parent] = now
	sweepMu.Unlock()

	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	uid := os.Getuid()
	cutoff := now.Add(-staleTempAge)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), tierATempPrefix) {
			continue
		}
		p := filepath.Join(parent, e.Name())
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() || fi.ModTime().After(cutoff) {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != uid {
			continue
		}
		_ = os.RemoveAll(p)
	}
}

// buildTierAEnv ensures cmd.Env is always explicit and non-nil (required by
// internal/proc) and always points TMPDIR at the private writable TempDir.
func buildTierAEnv(specEnv []string, tempDir string) ([]string, error) {
	if len(specEnv) == 0 {
		env, err := proc.Env(proc.TierA, proc.EnvOptions{TempDir: tempDir})
		if err != nil {
			return nil, fmt.Errorf("sandbox: build tier A env: %w", err)
		}
		return env.Vars, nil
	}
	out := make([]string, 0, len(specEnv)+1)
	replaced := false
	for _, kv := range specEnv {
		if k, _, ok := strings.Cut(kv, "="); ok && k == "TMPDIR" {
			if !replaced {
				out = append(out, "TMPDIR="+tempDir)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, "TMPDIR="+tempDir)
	}
	return out, nil
}

// collectHomes gathers the current process's home directory plus any distinct
// absolute HOME from the child environment so protected credential directories
// under either spelling are denied.
func collectHomes(childEnv []string) []string {
	var homes []string
	seen := map[string]bool{}
	add := func(h string) {
		if h == "" || !filepath.IsAbs(h) {
			return
		}
		h = filepath.Clean(h)
		if !seen[h] {
			seen[h] = true
			homes = append(homes, h)
		}
	}
	if h, err := osroot.Home(); err == nil {
		add(h)
	}
	for _, kv := range childEnv {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "HOME" {
			add(v)
		}
	}
	return homes
}

type seatbeltProfileConfig struct {
	TempDir        string
	TempDirLexical string
	Homes          []string
	// HostTempDirs are the operator's TMPDIR spellings (not the child's
	// private one); Podman machine keeps its API socket in <TMPDIR>/podman.
	HostTempDirs []string
	ReadRoots    []string
	Local        bool
	Loopback     bool
}

// darwinExtraHomeSocketDirs are additional macOS-specific container runtime
// socket locations beyond the shared internal/protected home entries.
var darwinExtraHomeSocketDirs = []string{
	".rd",
	"Library/Containers/com.docker.docker/Data",
}

// darwinHomeSocketDirs are the home-relative directories whose Unix sockets
// are denied for connect (network-outbound), not just for file-read.
var darwinHomeSocketDirs = []string{
	".docker", ".colima", ".orbstack", ".lima", ".rd",
	".local/share/containers/podman/machine",
	"Library/Containers/com.docker.docker/Data",
}

// darwinExtraSystemSockets are macOS-specific container socket paths beyond
// internal/protected system entries.
var darwinExtraSystemSockets = []string{
	"/var/run/podman/podman.sock",
	"/private/var/run/podman/podman.sock",
}

// darwinUserTempPodman matches <per-user TMPDIR>/podman for every user, so
// Podman machine sockets stay denied even when the harness itself runs with
// a different TMPDIR (for example under launchd).
const darwinUserTempPodman = `^(/private)?/var/folders/[^/]+/[^/]+/T/podman(/|$)`

// credentialReadDenyRegexes mirror secrets.IsCredentialTarget (directory
// components and file names anywhere in the path; matched case-insensitively
// as on APFS). They deny file-read-data only, so `ls -la`, `find` and
// `git status` still stat these files; their contents stay unreadable.
// TestDarwinTierACredentialParityWithSecretsMatcher keeps the two in step.
var credentialReadDenyRegexes = []string{
	sbplFold(`/\.(ssh|aws|azure|kube|gnupg|codex|cvkeharness|docker)(/|$)`),
	sbplFold(`/\.config/gcloud(/|$)`),
	sbplFold(`/(\.netrc|\.pgpass|\.npmrc|\.env|\.git-credentials|\.vault-token|id_rsa|id_ed25519|id_ecdsa|\.bash_history|\.zsh_history)$`),
	sbplFold(`/\.env\.[^/]*$`),
	sbplFold(`\.(pem|key|p12|pfx)$`),
}

// credentialReadAllowRegexes are the exceptions secrets.IsCredentialTarget
// also makes: .env templates. They are emitted before the protected-path
// denies, so they never reopen a file inside ~/.ssh, ~/.cvkeharness, ...
var credentialReadAllowRegexes = []string{
	sbplFold(`/\.env\.([^/]*\.)?(example|sample|template)$`),
}

// trustStoreAllow keeps public CA bundles readable despite the *.pem deny:
// the macOS bundle, Homebrew's ca-certificates / openssl cert.pem, and
// Python certifi bundles. This is the one deliberate divergence from
// secrets.IsCredentialTarget, which flags these by extension.
var trustStoreAllow = []string{
	`  (literal "/private/etc/ssl/cert.pem")`,
	`  (literal "/etc/ssl/cert.pem")`,
	`  (subpath "/private/etc/ssl/certs")`,
	`  (regex #"^/(opt/homebrew|usr/local)/etc/(ca-certificates|openssl(@[0-9.]+)?)/cert\.pem$")`,
	`  (regex #"^/(opt/homebrew|usr/local)/Cellar/ca-certificates/[^/]+/share/ca-certificates/cacert\.pem$")`,
	`  (regex #"/site-packages/(pip/_vendor/)?certifi/cacert\.pem$")`,
}

// sbplFold makes the ASCII letters of a regex case-insensitive ([aA]); SBPL
// regexes have no (?i) flag.
func sbplFold(rx string) string {
	var b strings.Builder
	for _, c := range rx {
		if lc := unicode.ToLower(c); c < 0x80 && unicode.IsLetter(c) {
			b.WriteString("[" + string(lc) + string(unicode.ToUpper(c)) + "]")
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

// buildSeatbeltArgs constructs the /usr/bin/sandbox-exec argument list:
//
//	-D KEY=VALUE ... -p <profile> --
//
// All dynamic paths (TMPDIR, home-derived protected paths, container socket
// paths) are passed exclusively via -D parameters and referenced as
// (param "KEY") in SBPL so untrusted path characters (quotes, parens,
// newlines, semicolons) can never alter the profile syntax. The static
// regexes in the profile are compile-time constants.
func buildSeatbeltArgs(cfg seatbeltProfileConfig) ([]string, string, error) {
	if cfg.TempDir == "" {
		return nil, "", errors.New("sandbox: empty TempDir")
	}
	if err := validateSeatbeltParamValue("TMPDIR", cfg.TempDir); err != nil {
		return nil, "", err
	}
	if cfg.TempDirLexical != "" {
		if err := validateSeatbeltParamValue("TMPDIR_LEX", cfg.TempDirLexical); err != nil {
			return nil, "", err
		}
	}
	for _, h := range cfg.Homes {
		if err := validateSeatbeltParamValue("HOME", h); err != nil {
			return nil, "", err
		}
	}

	var (
		readDenyPaths     []string
		readDenyRegexes   []string
		socketDenyPaths   []string
		socketDenyRegexes []string
	)
	readSeen := map[string]bool{}
	sockSeen := map[string]bool{}
	regexReadSeen := map[string]bool{}
	regexSockSeen := map[string]bool{}

	addReadPath := func(p string) error {
		if p == "" {
			return nil
		}
		if err := validateSeatbeltParamValue("read-deny", p); err != nil {
			return err
		}
		if !readSeen[p] {
			readSeen[p] = true
			readDenyPaths = append(readDenyPaths, p)
		}
		return nil
	}
	addSocketPath := func(p string) error {
		if p == "" {
			return nil
		}
		if err := validateSeatbeltParamValue("socket-deny", p); err != nil {
			return err
		}
		if !sockSeen[p] {
			sockSeen[p] = true
			socketDenyPaths = append(socketDenyPaths, p)
		}
		return nil
	}
	// addSocketDir denies reads and connects under p, in both its lexical
	// and resolved spelling: network-outbound matches the resolved path only.
	addSocketDir := func(p string) error {
		for _, candidate := range []string{p, resolveSymlinkAlias(p)} {
			if candidate == "" {
				continue
			}
			if err := addReadPath(candidate); err != nil {
				return err
			}
			if err := addSocketPath(candidate); err != nil {
				return err
			}
		}
		return nil
	}
	addRegex := func(rx string, socket bool) {
		if !regexReadSeen[rx] {
			regexReadSeen[rx] = true
			readDenyRegexes = append(readDenyRegexes, rx)
		}
		if socket && !regexSockSeen[rx] {
			regexSockSeen[rx] = true
			socketDenyRegexes = append(socketDenyRegexes, rx)
		}
	}

	// 1. Static system protected entries from internal/protected.
	sysSet := protected.New("")
	sysEntries := map[string]bool{}
	for _, e := range sysSet.Entries() {
		sysEntries[e] = true
		if hasGlobMeta(e) {
			rx, err := globPathToSBPLRegex(e)
			if err != nil {
				return nil, "", err
			}
			addRegex(rx, strings.HasSuffix(e, ".sock"))
			continue
		}
		if err := addReadPath(e); err != nil {
			return nil, "", err
		}
		if strings.HasSuffix(e, ".sock") {
			if err := addSocketPath(e); err != nil {
				return nil, "", err
			}
		}
	}
	for _, s := range darwinExtraSystemSockets {
		if err := addReadPath(s); err != nil {
			return nil, "", err
		}
		if err := addSocketPath(s); err != nil {
			return nil, "", err
		}
	}
	addRegex(darwinUserTempPodman, true)
	for _, t := range cfg.HostTempDirs {
		if t == "" || !filepath.IsAbs(t) {
			continue
		}
		if err := addSocketDir(filepath.Join(filepath.Clean(t), "podman")); err != nil {
			return nil, "", err
		}
	}

	// 2. Operator home-relative protected entries (both lexical and resolved
	// spellings from protected.New). Always passed via -D parameters — never
	// interpolated into SBPL text or converted to regexes.
	for _, home := range cfg.Homes {
		homeSet := protected.New(home)
		for _, e := range homeSet.Entries() {
			if sysEntries[e] {
				continue
			}
			if err := addReadPath(e); err != nil {
				return nil, "", err
			}
			if isHomeSocketSubtree(e) {
				if err := addSocketPath(e); err != nil {
					return nil, "", err
				}
			}
		}
		for _, rel := range darwinExtraHomeSocketDirs {
			if err := addSocketDir(filepath.Join(home, filepath.FromSlash(rel))); err != nil {
				return nil, "", err
			}
		}
	}

	// Build -D parameter list and static SBPL profile referencing only (param "...").
	var args []string
	var sb strings.Builder

	addParam := func(key, val string) {
		args = append(args, "-D", key+"="+val)
	}

	addParam("TMPDIR", cfg.TempDir)
	hasLexTmp := cfg.TempDirLexical != "" && cfg.TempDirLexical != cfg.TempDir
	if hasLexTmp {
		addParam("TMPDIR_LEX", cfg.TempDirLexical)
	}

	sb.WriteString("(version 1)\n")
	sb.WriteString("(allow default)\n")

	// Global write deny; allow writes strictly to private per-invocation TMPDIR
	// and standard sink/terminal device nodes.
	sb.WriteString("(deny file-write*)\n")
	sb.WriteString("(allow file-write*\n")
	sb.WriteString("  (subpath (param \"TMPDIR\"))\n")
	if hasLexTmp {
		sb.WriteString("  (subpath (param \"TMPDIR_LEX\"))\n")
	}
	sb.WriteString("  (literal \"/dev/null\")\n")
	sb.WriteString("  (literal \"/dev/tty\")\n")
	sb.WriteString("  (literal \"/dev/dtracehelper\"))\n")

	// Writes the file-write deny cannot see: cfprefsd persists `defaults
	// write` on the client's behalf, and POSIX shared memory lives outside
	// the filesystem. Preference reads stay allowed.
	sb.WriteString("(deny user-preference-write)\n")
	sb.WriteString("(deny ipc-posix-shm-write-create)\n")

	// macOS escape-vector denies (plan 2.2).
	sb.WriteString("(deny lsopen)\n")
	sb.WriteString("(deny appleevent-send)\n")
	sb.WriteString("(deny job-creation)\n")
	sb.WriteString("(deny system-fsctl)\n")
	sb.WriteString("(deny file-mount)\n")

	// Same-UID cross-process isolation: signals and proc_info (pid lists,
	// fds, task info) are limited to the process itself and its children.
	// This does NOT hide other processes' command lines: Darwin 25 does not
	// route sysctl(KERN_PROCARGS2) through a Seatbelt operation (neither
	// process-info* nor sysctl-read filters stop it), so a confined program
	// can still read them; Status().Warnings says so. pgrep/pkill, which get
	// argv from the root sysmond daemon, are cut off by the mach-lookup deny
	// below.
	sb.WriteString("(deny process-info*)\n")
	sb.WriteString("(allow process-info* (target self))\n")
	sb.WriteString("(allow process-info* (target children))\n")
	sb.WriteString("(deny signal)\n")
	sb.WriteString("(allow signal (target self))\n")
	sb.WriteString("(allow signal (target children))\n")

	// Mach service lookup denies: LaunchServices, AppleEvents,
	// Keychain/SecurityServer IPC, the pasteboard server (reads were already
	// refused; this also stops pbcopy replacing the clipboard) and sysmond
	// (process listings with full argv, served by a root daemon).
	sb.WriteString("(deny mach-lookup\n")
	sb.WriteString("  (global-name \"com.apple.lsd.open\")\n")
	sb.WriteString("  (global-name \"com.apple.lsd.mapdb\")\n")
	sb.WriteString("  (global-name \"com.apple.coreservices.quarantine-resolver\")\n")
	sb.WriteString("  (global-name \"com.apple.coreservices.appleevents\")\n")
	sb.WriteString("  (global-name \"com.apple.secd\")\n")
	sb.WriteString("  (global-name \"com.apple.securityd.xpc\")\n")
	sb.WriteString("  (global-name \"com.apple.pasteboard.1\")\n")
	sb.WriteString("  (global-name \"com.apple.sysmond\")\n")
	sb.WriteString("  (global-name-prefix \"com.apple.SecurityServer\"))\n")

	// Credential files by name anywhere (secrets.IsCredentialTarget), then
	// the template and trust-store exceptions. Later rules win in SBPL, so
	// the protected-path denies below override both exceptions.
	sb.WriteString("(deny file-read-data\n")
	for _, rx := range credentialReadDenyRegexes {
		sb.WriteString("  (regex #\"" + rx + "\")\n")
	}
	sb.WriteString(")\n")
	sb.WriteString("(allow file-read-data\n")
	for _, rx := range credentialReadAllowRegexes {
		sb.WriteString("  (regex #\"" + rx + "\")\n")
	}
	for _, line := range trustStoreAllow {
		sb.WriteString(line + "\n")
	}
	sb.WriteString(")\n")

	// Credential, state, and socket file-read* denies.
	if len(readDenyPaths) > 0 || len(readDenyRegexes) > 0 {
		sb.WriteString("(deny file-read*\n")
		for i, p := range readDenyPaths {
			key := "R" + strconv.Itoa(i)
			addParam(key, p)
			sb.WriteString("  (subpath (param \"")
			sb.WriteString(key)
			sb.WriteString("\"))\n")
		}
		for _, rx := range readDenyRegexes {
			sb.WriteString("  (regex #\"")
			sb.WriteString(rx)
			sb.WriteString("\")\n")
		}
		sb.WriteString(")\n")
	}

	// Local reads have no network access. Commands that need sockets keep
	// the narrower container-runtime Unix socket deny rules.
	if cfg.Local {
		sb.WriteString("(deny network*)\n")
		if cfg.Loopback {
			// Seatbelt's "localhost" matches this machine's own addresses
			// (loopback and its interfaces), never another host.
			sb.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
		}
	} else if len(socketDenyPaths) > 0 || len(socketDenyRegexes) > 0 {
		sb.WriteString("(deny network-outbound\n")
		for i, p := range socketDenyPaths {
			key := "S" + strconv.Itoa(i)
			addParam(key, p)
			sb.WriteString("  (remote unix-socket (subpath (param \"")
			sb.WriteString(key)
			sb.WriteString("\")))\n")
		}
		for _, rx := range socketDenyRegexes {
			sb.WriteString("  (remote unix-socket (regex #\"")
			sb.WriteString(rx)
			sb.WriteString("\"))\n")
		}
		sb.WriteString(")\n")
	}

	profile := sb.String()
	args = append(args, "-p", profile, "--")
	return args, profile, nil
}

func validateSeatbeltParamValue(label, val string) error {
	if strings.ContainsRune(val, '\x00') {
		return fmt.Errorf("sandbox: %s path contains NUL byte", label)
	}
	return nil
}

func hasGlobMeta(p string) bool {
	return strings.ContainsAny(p, "*?[")
}

// isHomeSocketSubtree reports whether the protected home entry p (in either
// spelling) is a container-engine socket directory or a socket itself.
func isHomeSocketSubtree(p string) bool {
	slashed := filepath.ToSlash(p)
	for _, rel := range darwinHomeSocketDirs {
		if strings.HasSuffix(slashed, "/"+rel) {
			return true
		}
	}
	return strings.HasSuffix(strings.ToLower(slashed), ".sock")
}

// globPathToSBPLRegex converts a static system glob entry from internal/protected
// (e.g. /etc/ssh/ssh_host_*) into a validated POSIX ERE suitable for SBPL
// (regex #"..."). It rejects any control or quote characters so SBPL string
// boundaries can never be broken.
func globPathToSBPLRegex(pattern string) (string, error) {
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c < 0x20 || c == 0x7f || c == '"' || c == '\\' {
			return "", fmt.Errorf("sandbox: invalid character 0x%02x in system pattern %q", c, pattern)
		}
		switch c {
		case '*':
			b.WriteString("[^/]*")
		case '?':
			b.WriteString("[^/]")
		case '.', '+', '^', '$', '(', ')', '[', ']', '{', '}', '|':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('$')
	return b.String(), nil
}

// resolveSymlinkAlias resolves the longest existing ancestor symlink of p,
// returning "" if unchanged or unresolvable.
func resolveSymlinkAlias(p string) string {
	p = filepath.Clean(p)
	dir, rest := p, ""
	for {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			out := filepath.Join(real, rest)
			if out == p {
				return ""
			}
			return out
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		rest = filepath.Join(filepath.Base(dir), rest)
		dir = parent
	}
}
