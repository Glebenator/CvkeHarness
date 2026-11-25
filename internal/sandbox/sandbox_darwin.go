//go:build darwin

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"golang.org/x/sys/unix"
)

const (
	// seatbeltBinary is the fixed absolute path to macOS sandbox-exec.
	// It is never resolved via PATH.
	seatbeltBinary = "/usr/bin/sandbox-exec"
	probeTimeout   = 5 * time.Second
)

// platformRunner implements Tier A confinement on macOS using Seatbelt
// (/usr/bin/sandbox-exec) and leaves Tier B unconfined for process hardening
// via internal/proc.
type platformRunner struct{}

var (
	darwinProbeOnce   sync.Once
	darwinProbeStatus Status
)

func (platformRunner) Status() Status {
	darwinProbeOnce.Do(func() {
		darwinProbeStatus = probeSeatbelt()
	})
	return darwinProbeStatus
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
	switch spec.Tier {
	case TierB:
		return prepareUnconfined(ctx, spec)
	case TierA:
		return r.prepareTierA(ctx, spec)
	default:
		return nil, errors.New("sandbox: unknown tier " + string(spec.Tier))
	}
}

func (r platformRunner) prepareTierA(ctx context.Context, spec Spec) (*Prepared, error) {
	if len(spec.Argv) == 0 || spec.Argv[0] == "" {
		return nil, errors.New("sandbox: empty argv")
	}
	if !r.Status().Available {
		return nil, ErrUnavailable
	}

	rawTmp, err := os.MkdirTemp("", "cvkeharness-tier-a-")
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

	homes := collectHomes(childEnv)
	sbArgs, _, err := buildSeatbeltArgs(seatbeltProfileConfig{
		TempDir:        realTmp,
		TempDirLexical: rawTmp,
		Homes:          homes,
		ReadRoots:      spec.ReadRoots,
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
	if h, err := os.UserHomeDir(); err == nil {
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
	ReadRoots      []string
}

// darwinExtraHomeSocketDirs are additional macOS-specific container runtime
// socket locations beyond the shared internal/protected home entries.
var darwinExtraHomeSocketDirs = []string{
	".rd",
	"Library/Containers/com.docker.docker/Data",
}

// darwinExtraSystemSockets are macOS-specific container socket paths beyond
// internal/protected system entries.
var darwinExtraSystemSockets = []string{
	"/var/run/podman/podman.sock",
	"/private/var/run/podman/podman.sock",
}

// buildSeatbeltArgs constructs the /usr/bin/sandbox-exec argument list:
//
//	-D KEY=VALUE ... -p <profile> --
//
// All dynamic paths (TMPDIR, home-derived protected paths, container socket
// paths) are passed exclusively via -D parameters and referenced as
// (param "KEY") in SBPL so untrusted path characters (quotes, parens,
// newlines, semicolons) can never alter the profile syntax.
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
			if !regexReadSeen[rx] {
				regexReadSeen[rx] = true
				readDenyRegexes = append(readDenyRegexes, rx)
			}
			if strings.HasSuffix(e, ".sock") && !regexSockSeen[rx] {
				regexSockSeen[rx] = true
				socketDenyRegexes = append(socketDenyRegexes, rx)
			}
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
			lex := filepath.Join(home, filepath.FromSlash(rel))
			for _, candidate := range []string{lex, resolveSymlinkAlias(lex)} {
				if candidate == "" {
					continue
				}
				if err := addReadPath(candidate); err != nil {
					return nil, "", err
				}
				if err := addSocketPath(candidate); err != nil {
					return nil, "", err
				}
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

	// macOS escape-vector denies (plan 2.2) plus same-UID cross-process
	// signal and process-info isolation.
	sb.WriteString("(deny lsopen)\n")
	sb.WriteString("(deny appleevent-send)\n")
	sb.WriteString("(deny job-creation)\n")
	sb.WriteString("(deny system-fsctl)\n")
	sb.WriteString("(deny file-mount)\n")
	sb.WriteString("(deny process-info*)\n")
	sb.WriteString("(allow process-info* (target self))\n")
	sb.WriteString("(deny signal)\n")
	sb.WriteString("(allow signal (target self))\n")
	sb.WriteString("(allow signal (target children))\n")

	// Mach service lookup denies blocking LaunchServices, AppleEvents, and
	// Keychain/SecurityServer IPC.
	sb.WriteString("(deny mach-lookup\n")
	sb.WriteString("  (global-name \"com.apple.lsd.open\")\n")
	sb.WriteString("  (global-name \"com.apple.lsd.mapdb\")\n")
	sb.WriteString("  (global-name \"com.apple.coreservices.quarantine-resolver\")\n")
	sb.WriteString("  (global-name \"com.apple.coreservices.appleevents\")\n")
	sb.WriteString("  (global-name \"com.apple.secd\")\n")
	sb.WriteString("  (global-name \"com.apple.securityd.xpc\")\n")
	sb.WriteString("  (global-name-prefix \"com.apple.SecurityServer\"))\n")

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

	// Container runtime Unix-domain socket connect denies.
	if len(socketDenyPaths) > 0 || len(socketDenyRegexes) > 0 {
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

func isHomeSocketSubtree(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	switch base {
	case ".docker", ".colima", ".orbstack", ".rd":
		return true
	}
	return strings.HasSuffix(base, ".sock")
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
