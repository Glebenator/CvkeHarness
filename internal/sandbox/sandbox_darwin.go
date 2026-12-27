//go:build darwin

// Implements macOS Seatbelt status probing, SBPL profile generation, and Tier A preparation.

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"golang.org/x/sys/unix"
)

const (
	seatbeltBinary     = "/usr/bin/sandbox-exec"
	probeTimeout       = 5 * time.Second
	probeRetryInterval = 30 * time.Second

	tierATempPrefix    = "cvkeharness-tier-a-"
	projectTempPrefix  = "cvkeharness-project-"
	staleTempAge       = 24 * time.Hour
	staleSweepInterval = time.Hour
)

var darwinTierAWarnings = []string{
	"Tier A on macOS can see other processes' command lines: Seatbelt does not mediate sysctl(KERN_PROCARGS2), so a confined program can read the arguments of other processes of the same user (pgrep and pkill are blocked because their sysmond lookup is denied)",
	"ps, top and lsof are unavailable in Tier A on macOS: setuid binaries cannot be executed and other processes' file and task information is denied",
	"Tier A on macOS can reach localhost TCP services when the command needs sockets: outbound TCP is not confined, so a container-engine API on 127.0.0.1:2375/2376 or any other unauthenticated local service is reachable",
}

type platformRunner struct{}

var (
	darwinStatusMu     sync.Mutex
	darwinStatusOK     *Status
	darwinStatusFailed Status
	darwinFailedAt     time.Time

	darwinProbeFunc = probeSeatbelt
	darwinNow       = time.Now
)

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
	switch spec.Tier {
	case TierB:
		return prepareUnconfined(ctx, spec)
	case TierA:
		if err := validateArgv(spec.Argv); err != nil {
			return nil, err
		}
		return r.prepareTierA(ctx, spec)
	default:
		return nil, errors.New("sandbox: unknown tier " + string(spec.Tier))
	}
}

func (r platformRunner) prepareTierA(ctx context.Context, spec Spec) (*Prepared, error) {
	if !r.Status().Available {
		return nil, ErrUnavailable
	}

	writeRoots, err := resolveWriteRoots(spec.WriteRoots, collectHomes(spec.Env))
	if err != nil {
		return nil, err
	}

	hostTmp := osroot.TempDir()
	sweepStaleTierATempDirs(hostTmp)

	prefix, removeTemp := tierATempPrefix, os.RemoveAll
	if len(writeRoots) > 0 {
		prefix, removeTemp = projectTempPrefix, removeProjectTemp
	}
	rawTmp, err := os.MkdirTemp(hostTmp, prefix)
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
		WriteRoots:     writeRoots,
		GitMarkers:     gitMarkers(spec.GitMarkers, writeRoots),
		Local:          spec.Local,
		Loopback:       spec.Loopback,
		LocalServer:    spec.LocalServer,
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
			_ = removeTemp(rawTmp)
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
		remove := os.RemoveAll
		switch {
		case strings.HasPrefix(e.Name(), tierATempPrefix):
		case strings.HasPrefix(e.Name(), projectTempPrefix):
			remove = removeProjectTemp
		default:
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
		_ = remove(p)
	}
}

var (
	errHoldsKeptFile = errors.New("sandbox: temporary folder holds a git repository or a credential file")

	credentialNames   = regexp.MustCompile(strings.Join(credentialReadDenyRegexes, "|"))
	publicCerts       = regexp.MustCompile(publicCertRegex + "|" + tempCertRegex)
	credentialSamples = regexp.MustCompile(strings.Join(credentialReadAllowRegexes, "|"))
)

func isCredentialName(p string) bool {
	return !publicCerts.MatchString(p) && credentialNames.MatchString(p) && !credentialSamples.MatchString(p)
}

func removeProjectTemp(dir string) error {
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.EqualFold(d.Name(), ".git") || isCredentialName(strings.TrimPrefix(p, dir)) {
			return errHoldsKeptFile
		}
		return nil
	})
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

func resolveWriteRoots(roots, homes []string) ([]string, error) {
	var out []string
	for _, root := range roots {
		if !filepath.IsAbs(root) {
			return nil, fmt.Errorf("sandbox: write root %q is not an absolute path", root)
		}
		real, err := filepath.EvalSymlinks(root)
		if err != nil {
			return nil, fmt.Errorf("sandbox: resolve write root: %w", err)
		}
		fi, err := os.Stat(real)
		if err != nil {
			return nil, fmt.Errorf("sandbox: resolve write root: %w", err)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("sandbox: write root %q is not a folder", root)
		}
		for _, home := range append([]string{"/"}, homes...) {
			if holdsPath(fi, home) || holdsPath(fi, filepath.Join(dataVolume, home)) {
				return nil, fmt.Errorf("sandbox: write root %q contains the home or root folder", root)
			}
		}
		out = append(out, real)
	}
	return out, nil
}

func gitMarkers(names, writeRoots []string) []string {
	var out []string
	for _, name := range names {
		folder, err := filepath.EvalSymlinks(filepath.Dir(name))
		if err != nil || filepath.Base(name) != ".git" {
			continue
		}
		name = filepath.Join(folder, ".git")
		inRoot := slices.ContainsFunc(writeRoots, func(root string) bool { return strings.HasPrefix(folder, root+"/") })
		if fi, err := os.Lstat(name); err == nil && fi.Mode().IsRegular() && inRoot {
			out = append(out, name)
		}
	}
	return out
}

func writeMarkerRules(sb *strings.Builder, addParam func(key, val string), markers, writeRoots []string) {
	var folders []string
	sb.WriteString("(allow file-write-data\n")
	for i, marker := range markers {
		key := "G" + strconv.Itoa(i)
		addParam(key, marker)
		sb.WriteString("  (literal (param \"" + key + "\"))\n")
		for dir := filepath.Dir(marker); !slices.Contains(writeRoots, dir) && !slices.Contains(folders, dir) && dir != "/"; dir = filepath.Dir(dir) {
			folders = append(folders, dir)
		}
	}
	sb.WriteString(")\n(deny file-write-unlink\n")
	for i, dir := range folders {
		key := "F" + strconv.Itoa(i)
		addParam(key, dir)
		sb.WriteString("  (literal (param \"" + key + "\"))\n")
	}
	sb.WriteString(")\n")
}

func holdsPath(dir fs.FileInfo, p string) bool {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	for {
		if fi, err := os.Stat(p); err == nil && os.SameFile(dir, fi) {
			return true
		}
		parent := filepath.Dir(p)
		if parent == p {
			return false
		}
		p = parent
	}
}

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
	HostTempDirs   []string
	ReadRoots      []string
	WriteRoots     []string
	GitMarkers     []string
	Local          bool
	Loopback       bool
	LocalServer    bool
}

const (
	dataVolume      = "/System/Volumes/Data"
	gitWriteRegex   = `/\.[gG][iI][tT](/|$)`
	publicCertRegex = `/cacert\.pem$`
	tempCertRegex   = `/tmp[a-z0-9_][a-z0-9_][a-z0-9_][a-z0-9_][a-z0-9_][a-z0-9_][a-z0-9_][a-z0-9_]cacert\.pem$`
	tempCertRule    = `(require-all (subpath (param "TMPDIR")) (regex #"` + tempCertRegex + `"))`
	nameServiceRule = `(allow network-outbound (remote unix-socket (literal "/private/var/run/mDNSResponder")))`
	engineTCPDeny   = `(deny network-outbound (remote ip "*:2375") (remote ip "*:2376") (with no-log))`
)

var projectMachServices = []string{
	"com.apple.FSEvents",
	"com.apple.SystemConfiguration.DNSConfiguration",
	"com.apple.SystemConfiguration.configd",
	"com.apple.bsd.dirhelper",
	"com.apple.cfprefsd.agent",
	"com.apple.cfprefsd.daemon",
	"com.apple.logd",
	"com.apple.system.logger",
	"com.apple.system.notification_center",
	"com.apple.system.opendirectoryd.libinfo",
	"com.apple.system.opendirectoryd.membership",
}

var projectNetworkMachServices = []string{
	"com.apple.dnssd.service",
	"com.apple.trustd",
	"com.apple.trustd.agent",
}

var darwinExtraHomeSocketDirs = []string{
	".rd",
	"Library/Containers/com.docker.docker/Data",
}

var darwinHomeSocketDirs = []string{
	".docker", ".colima", ".orbstack", ".lima", ".rd",
	".local/share/containers/podman/machine",
	"Library/Containers/com.docker.docker/Data",
}

var darwinExtraSystemSockets = []string{
	"/var/run/podman/podman.sock",
	"/private/var/run/podman/podman.sock",
}

const darwinUserTempPodman = `^(/private)?/var/folders/[^/]+/[^/]+/T/podman(/|$)`

var credentialReadDenyRegexes = []string{
	sbplFold(`/\.(ssh|aws|azure|kube|gnupg|codex|cvkeharness|docker)(/|$)`),
	sbplFold(`/\.config/(gcloud|gh)(/|$)`),
	sbplFold(`/(\.netrc|\.pgpass|\.npmrc|\.pypirc|\.curlrc|\.wgetrc|\.env|\.git-credentials|\.vault-token|id_rsa|id_ed25519|id_ecdsa|\.bash_history|\.zsh_history)$`),
	sbplFold(`/\.env\.[^/]*$`),
	sbplFold(`\.(pem|key|p12|pfx)$`),
}

var credentialReadAllowRegexes = []string{
	sbplFold(`/\.env\.([^/]*\.)?(example|sample|template)$`),
}

var trustStoreAllow = []string{
	`  (literal "/private/etc/ssl/cert.pem")`,
	`  (literal "/etc/ssl/cert.pem")`,
	`  (subpath "/private/etc/ssl/certs")`,
	`  (regex #"^/(opt/homebrew|usr/local)/etc/(ca-certificates|openssl(@[0-9.]+)?)/cert\.pem$")`,
	`  (regex #"^/(opt/homebrew|usr/local)/Cellar/ca-certificates/[^/]+/share/ca-certificates/cacert\.pem$")`,
	`  (regex #"^/(opt/homebrew|usr/local)/(lib/python[0-9.]+|Cellar/(python(@[0-9.]+)?|python-certifi)/[^/]+/(lib(exec)?/python[0-9.]+|Frameworks/Python\.framework/Versions/[0-9.]+/lib/python[0-9.]+))/site-packages/(pip/_vendor/)?certifi/cacert\.pem$")`,
	`  (regex #"^/Library/Frameworks/Python\.framework/Versions/[0-9.]+/lib/python[0-9.]+/site-packages/(pip/_vendor/)?certifi/cacert\.pem$")`,
}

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
	for _, root := range cfg.WriteRoots {
		if err := validateSeatbeltParamValue("write root", root); err != nil {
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

	sb.WriteString("(deny file-write*)\n")
	sb.WriteString("(allow file-write*\n")
	sb.WriteString("  (subpath (param \"TMPDIR\"))\n")
	if hasLexTmp {
		sb.WriteString("  (subpath (param \"TMPDIR_LEX\"))\n")
	}
	sb.WriteString("  (literal \"/dev/null\")\n")
	sb.WriteString("  (literal \"/dev/tty\")\n")
	sb.WriteString("  (literal \"/dev/dtracehelper\"))\n")

	if len(cfg.WriteRoots) > 0 {
		sb.WriteString("(allow file-write*\n")
		for i, root := range cfg.WriteRoots {
			key := "W" + strconv.Itoa(i)
			addParam(key, root)
			sb.WriteString("  (subpath (param \"" + key + "\"))\n")
		}
		sb.WriteString("  (literal \"/dev/stdout\")\n  (literal \"/dev/stderr\")\n  (regex #\"^/dev/fd/[0-9]+$\"))\n")
		sb.WriteString("(deny file-write* (regex #\"" + gitWriteRegex + "\"))\n")
		if len(cfg.GitMarkers) > 0 {
			writeMarkerRules(&sb, addParam, cfg.GitMarkers, cfg.WriteRoots)
		}
		sb.WriteString("(deny file-write-unlink\n")
		for i := range cfg.WriteRoots {
			sb.WriteString("  (literal (param \"W" + strconv.Itoa(i) + "\"))\n")
		}
		sb.WriteString("  (regex #\"" + sbplFold(`/\.config$`) + "\")\n")
		sb.WriteString("  (require-all\n    (require-any\n")
		for _, rx := range credentialReadDenyRegexes {
			sb.WriteString("      (regex #\"" + rx + "\")\n")
		}
		sb.WriteString("    )\n")
		for _, rx := range append([]string{publicCertRegex}, credentialReadAllowRegexes...) {
			sb.WriteString("    (require-not (regex #\"" + rx + "\"))\n")
		}
		sb.WriteString("    (require-not " + tempCertRule + ")\n")
		sb.WriteString("  ))\n")
	}

	sb.WriteString("(deny user-preference-write)\n")
	sb.WriteString("(deny ipc-posix-shm-write-create)\n")

	sb.WriteString("(deny lsopen)\n")
	sb.WriteString("(deny appleevent-send)\n")
	sb.WriteString("(deny job-creation)\n")
	sb.WriteString("(deny system-fsctl)\n")
	sb.WriteString("(deny file-mount)\n")

	sb.WriteString("(deny process-info*)\n")
	sb.WriteString("(allow process-info* (target self))\n")
	sb.WriteString("(allow process-info* (target children))\n")
	sb.WriteString("(deny signal)\n")
	sb.WriteString("(allow signal (target self))\n")
	sb.WriteString("(allow signal (target children))\n")
	if len(cfg.WriteRoots) > 0 {
		sb.WriteString("(allow signal (target same-sandbox))\n")
	}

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
	if len(cfg.WriteRoots) > 0 {
		services := projectMachServices
		if !cfg.Local {
			services = slices.Concat(services, projectNetworkMachServices)
		}
		sb.WriteString("(deny mach-lookup)\n(allow mach-lookup\n")
		for _, name := range services {
			sb.WriteString("  (global-name \"" + name + "\")\n")
		}
		sb.WriteString(")\n")
	}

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
	if len(cfg.WriteRoots) > 0 {
		sb.WriteString("  (regex #\"" + publicCertRegex + "\")\n  " + tempCertRule + "\n")
	}
	sb.WriteString(")\n")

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
	if len(cfg.WriteRoots) > 0 && len(readDenyPaths) > 0 {
		sb.WriteString("(deny file-write*\n")
		for i := range readDenyPaths {
			sb.WriteString("  (subpath (param \"R" + strconv.Itoa(i) + "\"))\n")
		}
		sb.WriteString(")\n")
	}

	if cfg.Local {
		sb.WriteString("(deny network*)\n")
		if cfg.Loopback {
			sb.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
		}
		if cfg.LocalServer {
			sb.WriteString("(allow network-bind (local ip \"localhost:*\"))\n")
			sb.WriteString("(allow network-inbound (local ip \"localhost:*\"))\n")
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

	if len(cfg.WriteRoots) > 0 {
		if !cfg.Local {
			sb.WriteString("(deny network-outbound (remote unix-socket))\n")
			sb.WriteString(nameServiceRule + "\n")
		}
		sb.WriteString(engineTCPDeny + "\n")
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
	slashed := filepath.ToSlash(p)
	for _, rel := range darwinHomeSocketDirs {
		if strings.HasSuffix(slashed, "/"+rel) {
			return true
		}
	}
	return strings.HasSuffix(strings.ToLower(slashed), ".sock")
}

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
